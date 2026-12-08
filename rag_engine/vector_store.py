"""
Lightweight portable Hybrid Vector + BM25 Store (CPU-only, zero native DB bloat).

Combines:
1. Dense semantic search via L2-normalized Ollama embeddings (cosine similarity)
2. Sparse lexical BM25 scoring with Turkish/English Unicode tokenization
3. Reciprocal Rank Fusion (RRF) for high-precision technical & acronym retrieval
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

TOKEN_RE = re.compile(r"[a-zA-Z0-9çğıöşüÇĞİÖŞÜ_\-]+", re.UNICODE)

STOPWORDS = {
    # English function words
    "a", "an", "and", "are", "as", "at", "be", "by", "do", "does", "for", "from",
    "how", "in", "is", "it", "of", "on", "or", "that", "the", "this", "to", "what",
    "when", "where", "which", "who", "why", "with",
    # Turkish function words
    "ve", "ile", "bir", "bu", "şu", "o", "da", "de", "ki", "mi", "mı", "mu", "mü",
    "için", "gibi", "daha", "çok", "en", "ne", "nedir", "nasıl", "neden", "hangi",
    "nelerdir", "veya", "ya", "olarak", "kadar",
}


def tokenize(text: str) -> list[str]:
    """Unicode-aware tokenizer preserving security identifiers like CWE-89, OWASP, set-euo."""
    # Turkish-safe lowercasing (handles İ -> i, I -> ı/i consistently)
    lowered = text.replace("İ", "i").replace("I", "i").lower()
    return [tok for tok in TOKEN_RE.findall(lowered) if len(tok) > 1 and tok not in STOPWORDS]


@dataclass
class RetrievalHit:
    chunk_id: str
    source_file: str
    doc_title: str
    section: str
    subsection: str
    text: str
    rrf_score: float
    dense_score: float
    bm25_score: float


class HybridVectorStore:
    def __init__(self, chunks: list[dict], embeddings: np.ndarray, manifest: dict) -> None:
        self.chunks = chunks
        self.embeddings = embeddings.astype(np.float32)
        self.manifest = manifest

        # Precompute BM25 statistics in memory (instant for <50k chunks)
        self._tokenized_docs = [tokenize(c["text"]) for c in chunks]
        self._doc_freqs: Counter[str] = Counter()
        for toks in self._tokenized_docs:
            for term in set(toks):
                self._doc_freqs[term] += 1
        self._doc_lens = [len(t) for t in self._tokenized_docs]
        self._avg_dl = (sum(self._doc_lens) / len(self._doc_lens)) if self._doc_lens else 1.0
        self._n_docs = len(chunks)

    def _bm25_scores(self, query: str, k1: float = 1.5, b: float = 0.75) -> np.ndarray:
        q_tokens = tokenize(query)
        scores = np.zeros(self._n_docs, dtype=np.float32)
        if not q_tokens or self._n_docs == 0:
            return scores

        for idx, doc_tokens in enumerate(self._tokenized_docs):
            if not doc_tokens:
                continue
            tf_map = Counter(doc_tokens)
            dl = self._doc_lens[idx]
            score = 0.0
            for term in q_tokens:
                df = self._doc_freqs.get(term, 0)
                if df == 0:
                    continue
                tf = tf_map.get(term, 0)
                if tf == 0:
                    continue
                idf = math.log((self._n_docs - df + 0.5) / (df + 0.5) + 1.0)
                denom = tf + k1 * (1.0 - b + b * (dl / self._avg_dl))
                score += idf * ((tf * (k1 + 1.0)) / denom)
            scores[idx] = score
        return scores

    def search(
        self,
        query: str,
        query_embedding: np.ndarray,
        top_k: int = 5,
        dense_weight: float = 0.65,
        bm25_weight: float = 0.35,
        rrf_k: int = 60,
    ) -> list[RetrievalHit]:
        """Execute Hybrid Dense + BM25 retrieval fused with Reciprocal Rank Fusion."""
        if self._n_docs == 0:
            return []

        q_vec = query_embedding.astype(np.float32)
        q_norm = np.linalg.norm(q_vec)
        if q_norm > 0:
            q_vec = q_vec / q_norm

        dense_scores = self.embeddings @ q_vec  # cosine similarity (embeddings are L2-normalized)
        bm25_scores = self._bm25_scores(query)

        dense_order = np.argsort(-dense_scores)
        bm25_order = np.argsort(-bm25_scores)

        dense_ranks = {int(idx): rank + 1 for rank, idx in enumerate(dense_order)}
        bm25_ranks = {int(idx): rank + 1 for rank, idx in enumerate(bm25_order)}

        fused: list[tuple[float, int]] = []
        has_bm25_match = bool(np.max(bm25_scores) > 0)
        for idx in range(self._n_docs):
            r_d = dense_ranks[idx]
            score = dense_weight / (rrf_k + r_d)
            if has_bm25_match and bm25_scores[idx] > 0:
                score += bm25_weight / (rrf_k + bm25_ranks[idx])
            fused.append((score, idx))

        fused.sort(key=lambda item: item[0], reverse=True)

        # Soft per-document diversity (max 2 chunks/file on first pass) so multi-topic
        # queries retrieve evidence from all relevant documents rather than saturating one file.
        selected: list[tuple[float, int]] = []
        per_file_counts: Counter[str] = Counter()
        max_per_file = 2 if top_k >= 4 else top_k

        for rrf_score, idx in fused:
            fname = self.chunks[idx]["source_file"]
            if per_file_counts[fname] < max_per_file:
                selected.append((rrf_score, idx))
                per_file_counts[fname] += 1
                if len(selected) >= top_k:
                    break

        if len(selected) < top_k:
            chosen = {idx for _, idx in selected}
            for rrf_score, idx in fused:
                if idx not in chosen:
                    selected.append((rrf_score, idx))
                    if len(selected) >= top_k:
                        break

        hits: list[RetrievalHit] = []
        for rrf_score, idx in selected:
            c = self.chunks[idx]
            hits.append(
                RetrievalHit(
                    chunk_id=c["chunk_id"],
                    source_file=c["source_file"],
                    doc_title=c["doc_title"],
                    section=c["section"],
                    subsection=c["subsection"],
                    text=c["text"],
                    rrf_score=float(rrf_score),
                    dense_score=float(dense_scores[idx]),
                    bm25_score=float(bm25_scores[idx]),
                )
            )
        return hits

    def save(self, store_dir: Path) -> None:
        store_dir.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(store_dir / "embeddings.npz", embeddings=self.embeddings)
        (store_dir / "chunks.json").write_text(
            json.dumps(self.chunks, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self.manifest["saved_at_utc"] = datetime.now(timezone.utc).isoformat()
        (store_dir / "manifest.json").write_text(
            json.dumps(self.manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, store_dir: Path) -> "HybridVectorStore":
        emb_file = store_dir / "embeddings.npz"
        chunks_file = store_dir / "chunks.json"
        manifest_file = store_dir / "manifest.json"
        if not (emb_file.exists() and chunks_file.exists() and manifest_file.exists()):
            raise FileNotFoundError(
                f"Vector store incomplete at {store_dir}. Run `python -m rag_engine.ingest` first."
            )
        embeddings = np.load(emb_file)["embeddings"]
        chunks = json.loads(chunks_file.read_text(encoding="utf-8"))
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        return cls(chunks=chunks, embeddings=embeddings, manifest=manifest)
