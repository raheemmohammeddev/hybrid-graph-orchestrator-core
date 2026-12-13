"""Layer 1: Tenant-scoped hybrid entry store (PostgreSQL 17 + pgvector + tsvector RRF).

Provides both:
1. PostgresHybridStore: Production adapter using psycopg + SQL Row-Level Security (RLS)
   session GUCs (`app.current_tenant_id`, `app.current_clearance_tier`, `app.current_acl_mask`).
2. InMemoryRLSHybridStore: Deterministic offline simulator that enforces the exact
   pre-scoring RLS predicate before computing dense cosine + lexical BM25 RRF fusion.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Any, Protocol

from ontology.policy_compiler import SecurityContext
from src.models import ChunkRecord, SeedResult

psycopg: Any = None
try:
    import psycopg as _psycopg_mod

    psycopg = _psycopg_mod
except ImportError:  # pragma: no cover - optional in offline unit env
    pass


_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")


def _tokenize(text: str) -> list[str]:
    tokens = _TOKEN_RE.findall(text.lower())
    expanded: list[str] = []
    for tok in tokens:
        expanded.append(tok)
        if "-" in tok or "_" in tok:
            expanded.extend(part for part in re.split(r"[-_]", tok) if part)
    return expanded


def deterministic_embed(text: str, dim: int = 64) -> tuple[float, ...]:
    """Deterministic L2-normalized feature-hashed embedding for offline reproducibility."""
    vec = [0.0] * dim
    tokens = _tokenize(text)
    if not tokens:
        vec[0] = 1.0
        return tuple(vec)

    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign
        # Character 3-grams preserve morphological overlap (deploy/deployment, etc.)
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                gram = tok[i : i + 3]
                gd = hashlib.sha256(gram.encode("utf-8")).digest()
                gb = int.from_bytes(gd[:4], "little") % dim
                gs = 0.35 if (gd[4] & 1) == 0 else -0.35
                vec[gb] += gs

    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        vec[0] = 1.0
        return tuple(vec)
    return tuple(v / norm for v in vec)


def _cosine_similarity(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    return sum(x * y for x, y in zip(a, b, strict=True))


class HybridStoreProtocol(Protocol):
    def search_rrf(
        self,
        ctx: SecurityContext,
        query_text: str,
        top_k: int = 5,
        rrf_k: int = 60,
        bypass_rls_unsafe: bool = False,
    ) -> list[SeedResult]: ...


class InMemoryRLSHybridStore:
    """In-memory PostgreSQL 17 RLS + halfvec HNSW + tsvector RRF equivalent."""

    def __init__(self, embedding_dim: int = 64) -> None:
        self.embedding_dim = embedding_dim
        self._chunks: list[ChunkRecord] = []
        self._tokenized_docs: dict[str, Counter[str]] = {}
        self._doc_freq: Counter[str] = Counter()

    def add_chunks(self, chunks: list[ChunkRecord]) -> None:
        for chunk in chunks:
            emb = chunk.embedding or deterministic_embed(
                f"{chunk.title} {chunk.content}", dim=self.embedding_dim
            )
            normalized = ChunkRecord(
                chunk_id=chunk.chunk_id,
                tenant_id=chunk.tenant_id,
                clearance_tier=chunk.clearance_tier,
                acl_mask=chunk.acl_mask,
                entity_ids=chunk.entity_ids,
                title=chunk.title,
                content=chunk.content,
                embedding=emb,
            )
            self._chunks.append(normalized)
            toks = _tokenize(f"{chunk.title} {chunk.content} {' '.join(chunk.entity_ids)}")
            counts = Counter(toks)
            self._tokenized_docs[chunk.chunk_id] = counts
            for term in counts:
                self._doc_freq[term] += 1

    @staticmethod
    def _passes_rls(chunk: ChunkRecord, ctx: SecurityContext) -> bool:
        return (
            chunk.tenant_id == ctx.tenant_id
            and chunk.clearance_tier <= ctx.clearance_tier
            and (chunk.acl_mask & ctx.acl_mask) > 0
        )

    def search_rrf(
        self,
        ctx: SecurityContext,
        query_text: str,
        top_k: int = 5,
        rrf_k: int = 60,
        bypass_rls_unsafe: bool = False,
    ) -> list[SeedResult]:
        # Pre-scoring RLS boundary (unless unsafe ablation mode explicitly requests bypass).
        eligible = (
            list(self._chunks)
            if bypass_rls_unsafe
            else [c for c in self._chunks if self._passes_rls(c, ctx)]
        )
        if not eligible:
            return []

        query_emb = deterministic_embed(query_text, dim=self.embedding_dim)
        query_terms = _tokenize(query_text)
        # Compute lexical IDF strictly over RLS-eligible rows
        # to avoid cross-tenant statistical side-channels.
        eligible_counts: dict[str, Counter[str]] = {
            c.chunk_id: self._tokenized_docs.get(c.chunk_id, Counter()) for c in eligible
        }
        eligible_df: Counter[str] = Counter()
        for counts in eligible_counts.values():
            for term in counts:
                eligible_df[term] += 1
        total_docs = max(len(eligible), 1)
        avg_dl = sum(sum(c.values()) for c in eligible_counts.values()) / total_docs or 1.0

        dense_scored: list[tuple[ChunkRecord, float]] = []
        lex_scored: list[tuple[ChunkRecord, float]] = []

        for chunk in eligible:
            d_score = _cosine_similarity(query_emb, chunk.embedding)
            dense_scored.append((chunk, d_score))

            counts = eligible_counts.get(chunk.chunk_id, Counter())
            dl = max(sum(counts.values()), 1)
            bm25 = 0.0
            k1 = 1.5
            b = 0.75
            for term in set(query_terms):
                tf = counts.get(term, 0)
                if tf == 0:
                    continue
                df = eligible_df.get(term, 0)
                idf = math.log(1.0 + (total_docs - df + 0.5) / (df + 0.5))
                denom = tf + k1 * (1.0 - b + b * (dl / avg_dl))
                bm25 += idf * ((tf * (k1 + 1.0)) / denom)
            if bm25 > 0.0:
                lex_scored.append((chunk, bm25))

        dense_scored.sort(key=lambda item: item[1], reverse=True)
        lex_scored.sort(key=lambda item: item[1], reverse=True)

        pool_limit = max(top_k * 4, 20)
        dense_ranks = {
            c.chunk_id: (rank, score)
            for rank, (c, score) in enumerate(dense_scored[:pool_limit], start=1)
        }
        lex_ranks = {
            c.chunk_id: (rank, score)
            for rank, (c, score) in enumerate(lex_scored[:pool_limit], start=1)
        }

        chunk_by_id = {c.chunk_id: c for c in eligible}
        candidate_ids = set(dense_ranks) | set(lex_ranks)
        results: list[SeedResult] = []
        for cid in candidate_ids:
            chunk = chunk_by_id[cid]
            d_rank, d_score = dense_ranks.get(cid, (None, 0.0))
            l_rank, l_score = lex_ranks.get(cid, (None, 0.0))
            rrf = (1.0 / (rrf_k + d_rank) if d_rank is not None else 0.0) + (
                1.0 / (rrf_k + l_rank) if l_rank is not None else 0.0
            )
            results.append(
                SeedResult(
                    chunk_id=chunk.chunk_id,
                    tenant_id=chunk.tenant_id,
                    clearance_tier=chunk.clearance_tier,
                    acl_mask=chunk.acl_mask,
                    entity_ids=chunk.entity_ids,
                    title=chunk.title,
                    content=chunk.content,
                    dense_score=round(d_score, 6),
                    lexical_score=round(l_score, 6),
                    rrf_score=round(rrf, 6),
                )
            )

        results.sort(key=lambda r: (r.rrf_score, r.dense_score), reverse=True)
        return results[:top_k]


class PostgresHybridStore:
    """Production PostgreSQL 17 + pgvector (halfvec/HNSW) + tsvector RRF store with RLS."""

    def __init__(self, dsn: str, embedding_dim: int = 64) -> None:
        if psycopg is None:
            raise RuntimeError("psycopg is required for live PostgreSQL connections.")
        self.dsn = dsn
        self.embedding_dim = embedding_dim

    def upsert_chunks(self, chunks: list[ChunkRecord]) -> int:
        """Upsert provenance-linked chunks into PostgreSQL 17 `tenant_chunks`."""
        inserted = 0
        with psycopg.connect(self.dsn) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    for chunk in chunks:
                        emb = chunk.embedding or deterministic_embed(
                            f"{chunk.title} {chunk.content}", dim=self.embedding_dim
                        )
                        emb_literal = "[" + ",".join(f"{x:.6f}" for x in emb) + "]"
                        cur.execute(
                            """
                            INSERT INTO tenant_chunks (
                                chunk_id, tenant_id, clearance_tier, acl_mask,
                                entity_ids, title, content, embedding
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::halfvec)
                            ON CONFLICT (chunk_id) DO UPDATE SET
                                tenant_id = EXCLUDED.tenant_id,
                                clearance_tier = EXCLUDED.clearance_tier,
                                acl_mask = EXCLUDED.acl_mask,
                                entity_ids = EXCLUDED.entity_ids,
                                title = EXCLUDED.title,
                                content = EXCLUDED.content,
                                embedding = EXCLUDED.embedding
                            """,
                            (
                                chunk.chunk_id,
                                chunk.tenant_id,
                                chunk.clearance_tier,
                                chunk.acl_mask,
                                list(chunk.entity_ids),
                                chunk.title,
                                chunk.content,
                                emb_literal,
                            ),
                        )
                        inserted += 1
        return inserted

    def search_rrf(
        self,
        ctx: SecurityContext,
        query_text: str,
        top_k: int = 5,
        rrf_k: int = 60,
        bypass_rls_unsafe: bool = False,
    ) -> list[SeedResult]:
        if bypass_rls_unsafe:
            raise PermissionError("PostgresHybridStore refuses to bypass Row-Level Security.")

        emb = deterministic_embed(query_text, dim=self.embedding_dim)
        emb_literal = "[" + ",".join(f"{x:.6f}" for x in emb) + "]"

        with psycopg.connect(self.dsn) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SET TRANSACTION READ ONLY")
                    cur.execute(
                        "SELECT set_config('app.current_tenant_id', %s, true)", (ctx.tenant_id,)
                    )
                    cur.execute(
                        "SELECT set_config('app.current_clearance_tier', %s, true)",
                        (str(ctx.clearance_tier),),
                    )
                    cur.execute(
                        "SELECT set_config('app.current_acl_mask', %s, true)",
                        (str(ctx.acl_mask),),
                    )
                    cur.execute(
                        """
                        SELECT chunk_id, tenant_id, clearance_tier, acl_mask, entity_ids,
                               title, content, dense_score, lexical_score, rrf_score
                        FROM pch_hybrid_rrf_search(%s::halfvec, %s, %s, %s)
                        """,
                        (emb_literal, query_text, top_k, rrf_k),
                    )
                    rows: list[tuple[Any, ...]] = cur.fetchall()

        return [
            SeedResult(
                chunk_id=str(row[0]),
                tenant_id=str(row[1]),
                clearance_tier=int(row[2]),
                acl_mask=int(row[3]),
                entity_ids=tuple(row[4] or ()),
                title=str(row[5]),
                content=str(row[6]),
                dense_score=float(row[7]),
                lexical_score=float(row[8]),
                rrf_score=float(row[9]),
            )
            for row in rows
        ]
