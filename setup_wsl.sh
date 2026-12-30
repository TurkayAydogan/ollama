#!/usr/bin/env bash
# SecScript-RAG Automated Setup & Embedding Script for Ubuntu / WSL
# Team 17 (Takım 17) — Secure Coding (CENG472) & Scripting Languages
#
# Usage:
#   chmod +x setup_wsl.sh
#   ./setup_wsl.sh                  # Default: bge-m3 + qwen2.5:3b
#   ./setup_wsl.sh nomic-embed-text # Ultra-lightweight embedding option

set -euo pipefail
IFS=$'\n\t'

EMBED_MODEL="${1:-bge-m3}"
LLM_BASE_MODEL="${2:-qwen2.5:3b}"
OLLAMA_URL="${OLLAMA_HOST:-http://127.0.0.1:11434}"

# Strict allow-list validation for model identifiers (CENG472 Week 3)
if [[ ! "$EMBED_MODEL" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$ ]] || [[ ! "$LLM_BASE_MODEL" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$ ]]; then
    echo "[ERROR] Invalid model name format." >&2
    exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$SCRIPT_DIR"

echo "================================================================"
echo " SecScript-RAG — Ubuntu WSL Setup & Ollama Embedding Pipeline"
echo " Team 17 | Base LLM: ${LLM_BASE_MODEL} | Embedder: ${EMBED_MODEL}"
echo "================================================================"

# 1. Verify Ollama is reachable (works with both native WSL Ollama and Windows host Ollama)
OLLAMA_CLI_AVAILABLE=0
if command -v ollama >/dev/null 2>&1; then
    OLLAMA_CLI_AVAILABLE=1
fi

if ! curl -fsS --max-time 5 "${OLLAMA_URL}/api/tags" >/dev/null 2>&1; then
    if [[ "$OLLAMA_CLI_AVAILABLE" -eq 1 ]]; then
        echo "[INFO] Ollama daemon not responding at ${OLLAMA_URL}; starting 'ollama serve' in background..."
        nohup ollama serve >/tmp/ollama_serve.log 2>&1 &
        sleep 3
    else
        echo "[ERROR] Cannot reach Ollama at ${OLLAMA_URL} and 'ollama' CLI is not installed in WSL." >&2
        echo "        Start Ollama on Windows/WSL or set OLLAMA_HOST=http://<host-ip>:11434" >&2
        exit 1
    fi
fi

# 2. Pull lightweight CPU-friendly models (no 27B / no Codex)
if [[ "$OLLAMA_CLI_AVAILABLE" -eq 1 ]]; then
    echo "[1/4] Pulling lightweight CPU generator model: ${LLM_BASE_MODEL}"
    ollama pull "$LLM_BASE_MODEL"

    echo "[2/4] Pulling embedding model: ${EMBED_MODEL}"
    ollama pull "$EMBED_MODEL"

    echo "[3/4] Creating custom RAG-grounded Ollama model: secscript-rag"
    ollama create secscript-rag -f ./Modelfile
else
    echo "[1/4] Pulling ${LLM_BASE_MODEL} via Ollama HTTP API (${OLLAMA_URL})..."
    curl -fsS "${OLLAMA_URL}/api/pull" -d "{\"name\":\"${LLM_BASE_MODEL}\",\"stream\":false}" >/dev/null

    echo "[2/4] Pulling ${EMBED_MODEL} via Ollama HTTP API (${OLLAMA_URL})..."
    curl -fsS "${OLLAMA_URL}/api/pull" -d "{\"name\":\"${EMBED_MODEL}\",\"stream\":false}" >/dev/null

    echo "[3/4] Note: 'ollama' CLI not in WSL; run 'ollama create secscript-rag -f Modelfile' on host (fallback qwen2.5:3b is already active)."
fi

# 3. Create isolated Python virtual environment and install minimal CPU deps
if [[ ! -d ".venv" ]]; then
    echo "[4/4] Creating Python virtual environment (.venv)..."
    python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

# 4. Run document ingestion & Ollama embedding
echo ""
echo "[EMBED] Building Hybrid Dense + BM25 vector store from knowledge_base/ ..."
python3 -m rag_engine.ingest \
    --kb ./knowledge_base \
    --out ./vector_store \
    --ollama-url "$OLLAMA_URL" \
    --embed-model "$EMBED_MODEL" \
    --cpu-only

echo ""
echo "================================================================"
echo " Setup complete! Launch SecScript Security Auditor:"
echo "   source .venv/bin/activate"
echo "   python3 -m streamlit run web_ui/app.py --server.address 127.0.0.1 --server.port 8501"
echo "   python3 -m audit_engine demo_examples/ --mode fast"
echo "================================================================"
