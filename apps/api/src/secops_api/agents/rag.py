"""RAG over approved corpora only (Sigma, ATT&CK, SOPs) using pgvector."""

import hashlib
import math
import re
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

DIM = 256
CORPORA = ("sigma", "attack", "sop")


def embed(s: str) -> list[float]:
    """Hashed bag-of-words. shortcut: swap for a real embedding model behind this function."""
    v = [0.0] * DIM
    for w in re.findall(r"[a-z0-9_.\-]+", s.lower()):
        v[int(hashlib.md5(w.encode(), usedforsecurity=False).hexdigest(), 16) % DIM] += 1
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def _vec(v: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in v) + "]"


def add_doc(
    s: Session, tenant: UUID | None, corpus: str, doc_id: str, body: str, approved: bool = True
) -> None:
    if corpus not in CORPORA:
        raise ValueError(f"unknown corpus {corpus}")
    s.execute(
        text(
            "INSERT INTO corpus_docs (tenant_id,corpus,doc_id,body,approved,embedding) "
            "VALUES (:t,:c,:d,:b,:a,CAST(:e AS vector))"
        ),
        {"t": tenant, "c": corpus, "d": doc_id, "b": body, "a": approved, "e": _vec(embed(body))},
    )


def search(s: Session, query: str, corpus: str | None = None, k: int = 3) -> list[dict[str, Any]]:
    rows = (
        s.execute(
            text(
                "SELECT corpus, doc_id, body, 1-(embedding <=> CAST(:e AS vector)) AS score "
                "FROM corpus_docs WHERE approved AND (CAST(:c AS text) IS NULL OR corpus=CAST(:c AS text)) "
                "ORDER BY embedding <=> CAST(:e AS vector) LIMIT :k"
            ),
            {"e": _vec(embed(query)), "c": corpus, "k": k},
        )
        .mappings()
        .all()
    )
    return [dict(r) for r in rows]
