"""Centralized CPU-optimized configuration for SecScript-RAG."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class RAGConfig:
    ollama_base_url: str = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
    llm_model: str = os.environ.get("RAG_LLM_MODEL", "secscript-rag")
    fallback_llm_model: str = os.environ.get("RAG_FALLBACK_LLM", "qwen2.5:3b")
    embed_model: str = os.environ.get("RAG_EMBED_MODEL", "bge-m3")
    kb_dir: Path = Path(os.environ.get("RAG_KB_DIR", str(PROJECT_ROOT / "knowledge_base")))
    store_dir: Path = Path(os.environ.get("RAG_STORE_DIR", str(PROJECT_ROOT / "vector_store")))

    # Chunking parameters tuned for 3B CPU models + 8K context embedders
    chunk_target_chars: int = 1100
    chunk_max_chars: int = 1500
    chunk_overlap_chars: int = 180

    # Hybrid retrieval (Dense + BM25 via Reciprocal Rank Fusion)
    top_k: int = 5
    dense_weight: float = 0.65
    bm25_weight: float = 0.35
    rrf_k: int = 60
    min_dense_score: float = 0.42

    # Generation budgets for predictable CPU execution
    num_ctx: int = 8192
    num_predict: int = 768
    temperature: float = 0.15
    top_p: float = 0.9
    repeat_penalty: float = 1.18
    request_timeout: tuple[int, int] = (10, 300)

    # Security limits (CENG472 Week 3 & Slide 62-63)
    max_query_chars: int = 1500
    max_file_bytes: int = 2 * 1024 * 1024  # 2 MB per KB file
    allowed_extensions: tuple[str, ...] = (".md", ".txt")


DEFAULT_CONFIG = RAGConfig()
