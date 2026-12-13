-- PostgreSQL 17 + pgvector (halfvec/HNSW + tsvector RRF) with Row-Level Security (RLS)
-- Enforces tenant_id, clearance_tier, and acl_mask isolation BEFORE similarity scoring.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS tenant_chunks (
    chunk_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    clearance_tier INTEGER NOT NULL CHECK (clearance_tier BETWEEN 0 AND 3),
    acl_mask INTEGER NOT NULL CHECK (acl_mask > 0),
    entity_ids TEXT[] NOT NULL DEFAULT '{}',
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    embedding halfvec(64) NOT NULL,
    tsv tsvector GENERATED ALWAYS AS (
        to_tsvector('english', coalesce(title, '') || ' ' || coalesce(content, ''))
    ) STORED,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenant_chunks_tenant_clearance
    ON tenant_chunks (tenant_id, clearance_tier);

CREATE INDEX IF NOT EXISTS idx_tenant_chunks_tsv
    ON tenant_chunks USING GIN (tsv);

CREATE INDEX IF NOT EXISTS idx_tenant_chunks_embedding_hnsw
    ON tenant_chunks USING hnsw (embedding halfvec_cosine_ops)
    WITH (m = 16, ef_construction = 64);

ALTER TABLE tenant_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_chunks FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pch_tenant_clearance_policy ON tenant_chunks;
CREATE POLICY pch_tenant_clearance_policy ON tenant_chunks
    AS RESTRICTIVE
    FOR SELECT
    USING (
        tenant_id = current_setting('app.current_tenant_id', true)
        AND clearance_tier <= COALESCE(NULLIF(current_setting('app.current_clearance_tier', true), '')::integer, -1)
        AND (acl_mask & COALESCE(NULLIF(current_setting('app.current_acl_mask', true), '')::integer, 0)) > 0
    );

-- Optional permissive companion policy for non-owner runtime role `pch_reader`.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pch_reader') THEN
        CREATE ROLE pch_reader NOLOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO pch_reader;
GRANT SELECT ON tenant_chunks TO pch_reader;

DROP POLICY IF EXISTS pch_reader_select_policy ON tenant_chunks;
CREATE POLICY pch_reader_select_policy ON tenant_chunks
    AS PERMISSIVE
    FOR SELECT
    TO PUBLIC
    USING (true);

-- Reciprocal Rank Fusion (RRF) search executed strictly under active RLS context.
CREATE OR REPLACE FUNCTION pch_hybrid_rrf_search(
    query_embedding halfvec(64),
    query_text TEXT,
    top_k INTEGER DEFAULT 10,
    rrf_k INTEGER DEFAULT 60
)
RETURNS TABLE (
    chunk_id TEXT,
    tenant_id TEXT,
    clearance_tier INTEGER,
    acl_mask INTEGER,
    entity_ids TEXT[],
    title TEXT,
    content TEXT,
    dense_score DOUBLE PRECISION,
    lexical_score DOUBLE PRECISION,
    rrf_score DOUBLE PRECISION
)
LANGUAGE sql
STABLE
AS $$
    WITH dense_ranked AS (
        SELECT
            c.chunk_id,
            1.0 - (c.embedding <=> query_embedding)::double precision AS dense_score,
            ROW_NUMBER() OVER (ORDER BY c.embedding <=> query_embedding ASC) AS dense_rank
        FROM tenant_chunks c
        ORDER BY c.embedding <=> query_embedding ASC
        LIMIT GREATEST(top_k * 4, 20)
    ),
    lexical_ranked AS (
        SELECT
            c.chunk_id,
            ts_rank_cd(c.tsv, websearch_to_tsquery('english', query_text))::double precision AS lexical_score,
            ROW_NUMBER() OVER (
                ORDER BY ts_rank_cd(c.tsv, websearch_to_tsquery('english', query_text)) DESC
            ) AS lexical_rank
        FROM tenant_chunks c
        WHERE c.tsv @@ websearch_to_tsquery('english', query_text)
        ORDER BY lexical_score DESC
        LIMIT GREATEST(top_k * 4, 20)
    ),
    fused AS (
        SELECT
            COALESCE(d.chunk_id, l.chunk_id) AS chunk_id,
            COALESCE(d.dense_score, 0.0) AS dense_score,
            COALESCE(l.lexical_score, 0.0) AS lexical_score,
            (
                COALESCE(1.0 / (rrf_k + d.dense_rank), 0.0) +
                COALESCE(1.0 / (rrf_k + l.lexical_rank), 0.0)
            )::double precision AS rrf_score
        FROM dense_ranked d
        FULL OUTER JOIN lexical_ranked l ON d.chunk_id = l.chunk_id
    )
    SELECT
        c.chunk_id,
        c.tenant_id,
        c.clearance_tier,
        c.acl_mask,
        c.entity_ids,
        c.title,
        c.content,
        f.dense_score,
        f.lexical_score,
        f.rrf_score
    FROM fused f
    JOIN tenant_chunks c ON c.chunk_id = f.chunk_id
    ORDER BY f.rrf_score DESC, f.dense_score DESC
    LIMIT top_k;
$$;
