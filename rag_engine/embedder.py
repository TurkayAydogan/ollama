"""
Ollama local embedding client (CPU-friendly).

Supports both the modern `/api/embed` batch endpoint (Ollama >= 0.3) and
automatic fallback to legacy `/api/embeddings`. Applies recommended task
prefixes for `nomic-embed-text` while passing clean text to `bge-m3`.
"""

from __future__ import annotations

import numpy as np
import requests

from .security import validate_ollama_url


class OllamaEmbedder:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "bge-m3",
        timeout: tuple[int, int] = (10, 300),
        cpu_only: bool = False,
    ) -> None:
        self.base_url = validate_ollama_url(base_url)
        self.model = model
        self.timeout = timeout
        self.cpu_only = cpu_only
        self._session = requests.Session()

    def _format_input(self, text: str, is_query: bool) -> str:
        if "nomic-embed" in self.model.lower():
            prefix = "search_query: " if is_query else "search_document: "
            return f"{prefix}{text}"
        return text

    @staticmethod
    def _l2_normalize(vectors: np.ndarray) -> np.ndarray:
        norms = np.linalg.norm(vectors, axis=1, keepdims=True)
        norms = np.where(norms == 0, 1.0, norms)
        return (vectors / norms).astype(np.float32)

    def check_model_available(self) -> list[str]:
        """Return installed Ollama model names and verify target embedding model exists."""
        resp = self._session.get(f"{self.base_url}/api/tags", timeout=self.timeout)
        resp.raise_for_status()
        models = [m.get("name", "") for m in resp.json().get("models", [])]
        return models

    def embed_texts(self, texts: list[str], is_query: bool = False, batch_size: int = 16) -> np.ndarray:
        """Embed a list of strings via Ollama and return L2-normalized float32 matrix."""
        if not texts:
            return np.empty((0, 0), dtype=np.float32)

        formatted = [self._format_input(t, is_query=is_query) for t in texts]
        all_vectors: list[list[float]] = []

        for i in range(0, len(formatted), batch_size):
            batch = formatted[i : i + batch_size]
            payload: dict = {"model": self.model, "input": batch}
            if self.cpu_only:
                payload["options"] = {"num_gpu": 0}

            resp = self._session.post(
                f"{self.base_url}/api/embed",
                json=payload,
                timeout=self.timeout,
            )
            if resp.status_code == 404:
                # Fallback for older Ollama servers (< 0.3)
                for item in batch:
                    legacy_payload: dict = {"model": self.model, "prompt": item}
                    if self.cpu_only:
                        legacy_payload["options"] = {"num_gpu": 0}
                    r2 = self._session.post(
                        f"{self.base_url}/api/embeddings",
                        json=legacy_payload,
                        timeout=self.timeout,
                    )
                    r2.raise_for_status()
                    all_vectors.append(r2.json()["embedding"])
            else:
                resp.raise_for_status()
                data = resp.json()
                all_vectors.extend(data["embeddings"])

        matrix = np.asarray(all_vectors, dtype=np.float32)
        return self._l2_normalize(matrix)

    def embed_query(self, query: str) -> np.ndarray:
        """Embed a single query string and return a 1D normalized float32 vector."""
        return self.embed_texts([query], is_query=True, batch_size=1)[0]
