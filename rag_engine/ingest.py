"""
Stage 1 & 2 CLI: Document Ingestion & Ollama Embedding Indexer.

Usage:
    python -m rag_engine.ingest
    python -m rag_engine.ingest --embed-model bge-m3 --cpu-only
    python -m rag_engine.ingest --embed-model nomic-embed-text
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from .chunker import Chunk, chunk_markdown_file
from .config import DEFAULT_CONFIG
from .embedder import OllamaEmbedder
from .security import sha256_file, validate_kb_file
from .vector_store import HybridVectorStore


def ingest_knowledge_base(
    kb_dir: Path,
    store_dir: Path,
    ollama_url: str,
    embed_model: str,
    cpu_only: bool = False,
) -> dict:
    start_time = time.perf_counter()
    if not kb_dir.is_dir():
        raise FileNotFoundError(f"Knowledge base directory not found: {kb_dir}")

    all_chunks: list[Chunk] = []
    file_provenance: list[dict] = []

    candidates = sorted(kb_dir.iterdir(), key=lambda p: p.name.lower())
    for path in candidates:
        if not path.is_file():
            continue
        if path.suffix.lower() not in DEFAULT_CONFIG.allowed_extensions:
            continue
        safe_path = validate_kb_file(
            base_dir=kb_dir,
            candidate=path,
            allowed_ext=DEFAULT_CONFIG.allowed_extensions,
            max_bytes=DEFAULT_CONFIG.max_file_bytes,
        )
        doc_chunks = chunk_markdown_file(
            safe_path,
            target_chars=DEFAULT_CONFIG.chunk_target_chars,
            max_chars=DEFAULT_CONFIG.chunk_max_chars,
            overlap_chars=DEFAULT_CONFIG.chunk_overlap_chars,
        )
        all_chunks.extend(doc_chunks)
        file_provenance.append(
            {
                "file": safe_path.name,
                "size_bytes": safe_path.stat().st_size,
                "sha256": sha256_file(safe_path),
                "chunk_count": len(doc_chunks),
            }
        )
        print(f"  [CHUNKED] {safe_path.name:<52} -> {len(doc_chunks):>3} chunks")

    if not all_chunks:
        raise RuntimeError(f"No valid .md/.txt files found in {kb_dir}")

    print(f"\n[EMBED] Connecting to Ollama at {ollama_url} using model `{embed_model}` (cpu_only={cpu_only})...")
    embedder = OllamaEmbedder(
        base_url=ollama_url,
        model=embed_model,
        timeout=DEFAULT_CONFIG.request_timeout,
        cpu_only=cpu_only,
    )

    embed_start = time.perf_counter()
    texts = [c.text for c in all_chunks]
    embeddings = embedder.embed_texts(texts, is_query=False, batch_size=16)
    embed_elapsed = time.perf_counter() - embed_start

    manifest = {
        "project": "SecScript-RAG (Team 17 — CENG472 Secure Coding & Scripting Languages)",
        "embed_model": embed_model,
        "embedding_dim": int(embeddings.shape[1]),
        "chunk_count": len(all_chunks),
        "chunk_target_chars": DEFAULT_CONFIG.chunk_target_chars,
        "chunk_overlap_chars": DEFAULT_CONFIG.chunk_overlap_chars,
        "cpu_only_indexed": cpu_only,
        "embed_seconds": round(embed_elapsed, 2),
        "chunks_per_sec": round(len(all_chunks) / max(embed_elapsed, 1e-6), 2),
        "source_documents": file_provenance,
    }

    store = HybridVectorStore(
        chunks=[c.to_dict() for c in all_chunks],
        embeddings=embeddings,
        manifest=manifest,
    )
    store.save(store_dir)

    total_elapsed = time.perf_counter() - start_time
    print(
        f"\n[OK] Indexed {len(all_chunks)} chunks ({embeddings.shape[1]}-dim) "
        f"in {embed_elapsed:.2f}s ({manifest['chunks_per_sec']} chunks/s, total {total_elapsed:.2f}s)."
    )
    print(f"[OK] Saved portable vector store to: {store_dir}")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Ingest & embed SecScript-RAG knowledge base via Ollama.")
    parser.add_argument("--kb", type=Path, default=DEFAULT_CONFIG.kb_dir, help="Knowledge base directory")
    parser.add_argument("--out", type=Path, default=DEFAULT_CONFIG.store_dir, help="Vector store output directory")
    parser.add_argument("--ollama-url", default=DEFAULT_CONFIG.ollama_base_url, help="Ollama API base URL")
    parser.add_argument("--embed-model", default=DEFAULT_CONFIG.embed_model, help="Ollama embedding model (e.g. bge-m3, nomic-embed-text)")
    parser.add_argument("--cpu-only", action="store_true", help="Force CPU-only inference in Ollama (num_gpu=0)")
    args = parser.parse_args()

    try:
        ingest_knowledge_base(
            kb_dir=args.kb,
            store_dir=args.out,
            ollama_url=args.ollama_url,
            embed_model=args.embed_model,
            cpu_only=args.cpu_only,
        )
        return 0
    except Exception as exc:
        print(f"[ERROR] Ingestion failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
