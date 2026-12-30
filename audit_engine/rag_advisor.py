"""
RAG Security Knowledge Advisor wrapping our existing local Hybrid Vector Store.

Reuses `rag_engine.vector_store.HybridVectorStore` and `rag_engine.embedder.OllamaEmbedder`.
- Retrieves relevant CWE / OWASP / Secure Coding guidance for detected vulnerabilities.
- Automatically falls back to BM25-only lexical retrieval when Ollama is unavailable.
- Sanitizes all retrieved passages and flags any embedded prompt-injection attempts.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

from rag_engine.config import DEFAULT_CONFIG
from rag_engine.embedder import OllamaEmbedder
from rag_engine.vector_store import HybridVectorStore
from .models import PromptInjectionAlert, RAGReference
from .prompt_guard import sanitize_untrusted_text, scan_rag_text_for_injection


class SecurityRAGAdvisor:
    """Retrieves grounded CWE/OWASP guidance while treating all KB text as untrusted data."""

    def __init__(
        self,
        store_dir: Path = DEFAULT_CONFIG.store_dir,
        ollama_url: str = DEFAULT_CONFIG.ollama_base_url,
        cpu_only: bool = False,
    ) -> None:
        self.store_dir = store_dir
        self.ollama_url = ollama_url
        self.cpu_only = cpu_only
        self.store: HybridVectorStore | None = None
        self.embedder: OllamaEmbedder | None = None
        self.rag_available: bool = False
        self.dense_available: bool = False
        self.status_note: str = ""

        try:
            self.store = HybridVectorStore.load(store_dir)
            self.rag_available = True
            embed_model = self.store.manifest.get("embed_model", DEFAULT_CONFIG.embed_model)
            self.embedder = OllamaEmbedder(
                base_url=ollama_url,
                model=embed_model,
                timeout=(3, 25),
                cpu_only=cpu_only,
            )
            self.dense_available = True
        except Exception as exc:
            self.rag_available = False
            self.status_note = f"RAG vector store unavailable ({exc}); static analysis continued without RAG."

    def retrieve_guidance(
        self,
        query: str,
        top_k: int = 3,
    ) -> tuple[list[RAGReference], list[PromptInjectionAlert], str | None]:
        """
        Retrieve relevant CWE/OWASP guidance for a code/vulnerability query.
        Returns (references, rag_injection_alerts, limitation_note).
        """
        if not self.rag_available or self.store is None:
            return [], [], self.status_note or "RAG store unavailable."

        limitation: str | None = None
        hits = []
        if self.dense_available and self.embedder is not None:
            try:
                q_vec = self.embedder.embed_query(query)
                hits = self.store.search(
                    query=query,
                    query_embedding=q_vec,
                    top_k=top_k,
                    dense_weight=DEFAULT_CONFIG.dense_weight,
                    bm25_weight=DEFAULT_CONFIG.bm25_weight,
                    rrf_k=DEFAULT_CONFIG.rrf_k,
                )
            except Exception:
                # Graceful degradation to pure BM25 on the loaded corpus
                self.dense_available = False
                limitation = "Ollama embedding unavailable; RAG fell back to local BM25 lexical retrieval."

        if not hits:
            # BM25-only fallback using zero dense vector (ranks purely by BM25 score)
            dim = int(self.store.embeddings.shape[1]) if self.store.embeddings.ndim == 2 else 1
            zero_vec = np.zeros(dim, dtype=np.float32)
            hits = self.store.search(
                query=query,
                query_embedding=zero_vec,
                top_k=top_k,
                dense_weight=0.0,
                bm25_weight=1.0,
                rrf_k=DEFAULT_CONFIG.rrf_k,
            )
            hits = [h for h in hits if h.bm25_score > 0]

        refs: list[RAGReference] = []
        alerts: list[PromptInjectionAlert] = []
        for h in hits:
            pi = scan_rag_text_for_injection(h.source_file, h.text)
            if pi is not None:
                alerts.append(pi)
            safe_excerpt = sanitize_untrusted_text(h.text)[:480].strip()
            refs.append(
                RAGReference(
                    source_file=h.source_file,
                    section=h.section,
                    chunk_id=h.chunk_id,
                    score=round(h.dense_score if h.dense_score > 0 else h.bm25_score, 3),
                    excerpt=safe_excerpt,
                )
            )
        return refs, alerts, limitation
