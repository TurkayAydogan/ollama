"""
Build the deliverable `rag.zip` archive cleanly and verify its contents.

Includes:
- HOW_TO_IMPLEMENT.md (complete tutorial + verified example runs)
- LICENSE (MIT)
- Modelfile, docker-compose.yml, requirements.txt, setup_wsl.sh, setup_windows.ps1
- knowledge_base/*.md (curated CENG472 + OWASP + Secure Scripting corpus)
- rag_engine/*.py (modular Secure RAG engine)
- vector_store/* (pre-built portable Ollama embedding index)
- evaluation/* & tests/*

Excludes: .git/, __pycache__/, .venv/, .env, rag.zip itself.
"""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_ZIP = ROOT / "rag.zip"

INCLUDE_FILES = [
    "HOW_TO_IMPLEMENT.md",
    "USER_GUIDE.md",
    "README.md",
    "LICENSE",
    "Modelfile",
    "docker-compose.yml",
    "requirements.txt",
    "setup_wsl.sh",
    "setup_windows.ps1",
]

INCLUDE_DIRS = [
    "audit_engine",
    "web_ui",
    "demo_examples",
    "knowledge_base",
    "rag_engine",
    "vector_store",
    "evaluation",
    "tests",
]

SKIP_PARTS = {"__pycache__", ".git", ".venv", ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def build_zip() -> None:
    entries: list[Path] = []
    for rel in INCLUDE_FILES:
        p = ROOT / rel
        if p.is_file():
            entries.append(p)
        else:
            raise FileNotFoundError(f"Required deliverable missing: {rel}")

    for dname in INCLUDE_DIRS:
        dpath = ROOT / dname
        if not dpath.is_dir():
            raise FileNotFoundError(f"Required directory missing: {dname}")
        for p in sorted(dpath.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_PARTS for part in p.parts):
                continue
            if p.suffix.lower() in SKIP_SUFFIXES:
                continue
            entries.append(p)

    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in entries:
            arcname = p.relative_to(ROOT).as_posix()
            # Guard against Zip Slip
            assert not arcname.startswith("/") and ".." not in arcname.split("/")
            zf.write(p, arcname=arcname)

    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[OK] Built {OUT_ZIP.name}: {OUT_ZIP.stat().st_size:,} bytes ({len(entries)} files)")
    print(f"[OK] SHA-256: {sha}")
    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"Corrupt zip entry: {bad}")
        for info in zf.infolist():
            print(f"  - {info.filename:<64} ({info.file_size:>8,} B -> {info.compress_size:>7,} B)")


if __name__ == "__main__":
    build_zip()
