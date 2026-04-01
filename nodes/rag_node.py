"""RAG Node – Hybrid search against CSIC / SecLists malicious payloads.

Responsibilities:
- Take the normalised payloads and execute a Hybrid Search (dense vector +
  BM25 sparse) against a Qdrant collection.
- Return the top-k most similar known-malicious payload examples as
  ``rag_context`` so the LLM can make a more informed decision.
"""

from __future__ import annotations

import logging
from typing import Any

from qdrant_client import QdrantClient, models
from qdrant_client.http.exceptions import UnexpectedResponse
from sentence_transformers import SentenceTransformer

from config.settings import settings
from schema.state import GraphState

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Qdrant client (lazy singleton)
# ---------------------------------------------------------------------------
_qdrant_client: QdrantClient | None = None
_dense_embedder: SentenceTransformer | None = None


def _get_qdrant() -> QdrantClient:
    """Return a shared Qdrant client, creating it on first call."""
    global _qdrant_client
    if _qdrant_client is None:
        _qdrant_client = QdrantClient(
            url=settings.qdrant_url,
            api_key=settings.qdrant_api_key or None,
            timeout=10,
        )
    return _qdrant_client


def _get_dense_embedder() -> SentenceTransformer:
    """Return a shared dense embedder for payload/code vectors."""
    global _dense_embedder
    if _dense_embedder is None:
        _dense_embedder = SentenceTransformer(
            settings.rag_dense_model,
            trust_remote_code=True,
        )
    return _dense_embedder


def _dense_vector(text: str) -> list[float]:
    """Encode text with the configured dense embedding model."""
    model = _get_dense_embedder()
    vector = model.encode(text, normalize_embeddings=True)
    return vector.tolist() if hasattr(vector, "tolist") else list(vector)


def _hybrid_query_points(client: QdrantClient, payload: str, limit: int) -> Any:
    """Run dense+keyword hybrid search with RRF fusion.

    Dense branch uses Jina code embeddings. Sparse branch keeps the
    existing BM25 keyword behavior.
    """
    dense_query = _dense_vector(payload)
    prefetch_limit = max(limit * 2, 10)

    return client.query_points(
        collection_name=settings.qdrant_collection,
        prefetch=[
            models.Prefetch(
                query=dense_query,
                using=settings.qdrant_dense_vector_name,
                limit=prefetch_limit,
            ),
            models.Prefetch(
                query=models.Document(text=payload, model="Qdrant/bm25"),
                using=settings.qdrant_sparse_vector_name,
                limit=prefetch_limit,
            ),
        ],
        query=models.FusionQuery(fusion=models.Fusion.RRF),
        limit=limit,
        with_payload=True,
    )


def search_similar_payloads(payload: str, limit: int | None = None) -> list[dict[str, Any]]:
    """Search threat intel payloads using hybrid dense+sparse retrieval.

    Returns a list of {score, payload} dictionaries for direct reuse by
    the API tools and the RAG node.
    """
    if not payload or not _collection_ready():
        return []

    client = _get_qdrant()
    top_k = limit or settings.rag_top_k

    try:
        results = _hybrid_query_points(client, payload, top_k)
    except Exception as exc:
        # Backward-compatible fallback for collections that are not yet
        # configured with named dense/sparse vectors.
        logger.warning("Hybrid query failed; falling back to text query: %s", exc)
        results = client.query_points(
            collection_name=settings.qdrant_collection,
            query=payload,
            limit=top_k,
            with_payload=True,
        )

    hits: list[dict[str, Any]] = []
    for point in results.points:
        record = point.payload or {}
        category = record.get("category") or record.get("attack_type") or "Unknown"
        raw_payload = (
            record.get("raw_payload")
            or record.get("payload")
            or record.get("content")
            or ""
        )
        text = record.get("text") or (
            f"Attack Type: {category} | Payload: {raw_payload}" if raw_payload else ""
        )
        if text:
            hits.append(
                {
                    "score": float(point.score),
                    "payload": text,
                    "record": {
                        "text": text,
                        "category": category,
                        "raw_payload": raw_payload,
                    },
                }
            )
    return hits


def _collection_ready() -> bool:
    """Check whether the target collection exists and is accessible."""
    try:
        client = _get_qdrant()
        client.get_collection(settings.qdrant_collection)
        return True
    except (UnexpectedResponse, Exception) as exc:
        logger.warning("Qdrant collection '%s' not available: %s", settings.qdrant_collection, exc)
        return False


# ---------------------------------------------------------------------------
# Node function
# ---------------------------------------------------------------------------

def rag_node(state: GraphState) -> dict[str, Any]:
    """Perform Hybrid RAG search and populate ``rag_context``.

    Queries Qdrant with each normalised payload using both dense vector
    similarity and BM25 sparse matching (Hybrid Search).  Returns the
    top-k most similar known-malicious payloads as context strings.

    Gracefully degrades to empty context if the collection is not yet
    populated or Qdrant is unreachable.
    """
    payloads = state.get("normalized_payloads", [])

    if not payloads:
        return {"rag_context": []}

    # Skip if collection isn't set up yet
    if not _collection_ready():
        logger.info("RAG node: collection not ready – returning empty context")
        return {"rag_context": []}

    seen: set[str] = set()
    rag_context: list[str] = []

    for payload in payloads:
        try:
            hits = search_similar_payloads(payload, settings.rag_top_k)

            for hit in hits:
                text = hit["payload"]
                if text and text not in seen:
                    seen.add(text)
                    rag_context.append(text)

        except Exception as exc:
            logger.warning("RAG search failed for payload chunk: %s", exc)
            continue

    # Trim to top-k total across all payloads
    rag_context = rag_context[: settings.rag_top_k]

    logger.info(
        "RAG node: retrieved %d context snippet(s) for %d payload(s)",
        len(rag_context),
        len(payloads),
    )
    return {"rag_context": rag_context}


# ---------------------------------------------------------------------------
# Standalone helper – used by the async batch worker
# ---------------------------------------------------------------------------

def rag_search_for_payloads(payloads: list[str]) -> list[str]:
    """Run hybrid search for a list of payloads and return context strings.

    This is a synchronous utility called from the batch processor via
    ``run_in_executor``.  It mirrors the logic of :func:`rag_node` but
    returns a plain list instead of a state dict.
    """
    if not payloads or not _collection_ready():
        return []

    seen: set[str] = set()
    context: list[str] = []

    for payload in payloads:
        try:
            hits = search_similar_payloads(payload, settings.rag_top_k)
            for hit in hits:
                text = hit["payload"]
                if text and text not in seen:
                    seen.add(text)
                    context.append(text)
        except Exception as exc:
            logger.warning("RAG search failed for payload chunk: %s", exc)
            continue

    return context[: settings.rag_top_k]
