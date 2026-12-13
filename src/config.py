"""Environment-driven configuration for PCH-GraphRAG."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    postgres_host: str = os.getenv("POSTGRES_HOST", "localhost")
    postgres_port: int = int(os.getenv("POSTGRES_PORT", "5432"))
    postgres_user: str = os.getenv("POSTGRES_USER", "pch_admin")
    postgres_password: str = os.getenv("POSTGRES_PASSWORD", "")
    postgres_db: str = os.getenv("POSTGRES_DB", "pch_graphrag")
    neo4j_uri: str = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    neo4j_user: str = os.getenv("NEO4J_USER", "neo4j")
    neo4j_password: str = os.getenv("NEO4J_PASSWORD", "")
    ontology_path: Path = Path(
        os.getenv("PCH_ONTOLOGY_PATH", "ontology/enterprise_infra_ontology.yaml")
    )
    backend_mode: str = os.getenv("PCH_BACKEND_MODE", "inmemory")
    embedding_dim: int = int(os.getenv("PCH_EMBEDDING_DIM", "64"))
    rrf_k: int = int(os.getenv("PCH_RRF_K", "60"))

    @property
    def postgres_dsn(self) -> str:
        return (
            f"postgresql://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )
