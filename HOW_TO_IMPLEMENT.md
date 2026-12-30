# SecScript Security Auditor — Installation, RAG Embedding & Execution Guide (`HOW_TO_IMPLEMENT.md`)

> **Team:** Team 17 — Gazi University, Faculty of Engineering, Department of Computer Engineering  
> **Instructor:** Asst. Prof. Dr. Uraz Yavanoğlu  
> **Courses:** CENG472 Secure Coding & CENG367 Scripting Languages  
> **Contributors:** Türkay Aydoğan (`23118080010`) · İsa Emir Yüksel (`22118080043`) · İsmail İbiş (`24118080006`)  
> **License:** MIT License

---

## 1. Overview & CPU-Friendly Model Selection

**SecScript Security Auditor** is a local, offline-capable source-code security auditing system powered by deterministic AST/taint static analysis, a portable Hybrid RAG engine (Dense + BM25 RRF), local Ollama inference, an independent verification agent, and a browser-based Streamlit Web UI.

### Lightweight Local Model Architecture

| Component | Selected Model | Disk Footprint | Approx. CPU RAM | Design Rationale |
| --- | --- | --- | --- | --- |
| **Generator LLM (Deep Scan)** | `qwen2.5:3b` → custom `secscript-rag` (`Modelfile`) | ~1.8 GB (`Q4_K_M`) | ~2.5–3.5 GB | Compact 3B instruction-tuned model that runs cleanly on standard laptops without requiring a dedicated GPU or 20+ GB RAM. Low temperature (`0.1–0.15`) keeps JSON output structured and factual. |
| **Primary Embedding Model** | `bge-m3` | ~1.1 GB (1024-dim, 8K ctx) | ~1.5 GB | High-precision multilingual embeddings supporting both English and Turkish technical queries over CWE/OWASP documentation. |
| **Ultra-Light Embedding Fallback** | `nomic-embed-text` | ~274 MB (768-dim, 8K ctx) | ~0.5 GB | Supported via `--embed-model nomic-embed-text` for constrained low-RAM CPU machines (≤ 8 GB RAM). |
| **Offline Fallback** | Local BM25-Only + Deterministic Static Engine | 0 MB extra | < 100 MB | If Ollama is unavailable, static AST/taint analysis and BM25 lexical RAG retrieval continue working without interruption. |

### Curated Knowledge Base (`knowledge_base/` — 9 Structured Markdown Documents, 248 Chunks)

| File | Scope |
| --- | --- |
| `01_ceng472_week1_security_mindset_sdlc.md` | Security mindset, CIA triad, risk fundamentals, Secure SDLC, defense-in-depth, SAST/DAST |
| `02_ceng472_week2_threat_modeling_requirements.md` | Threat modeling, trust boundaries, DFDs, STRIDE, abuse cases, attack trees, risk registers |
| `03_ceng472_week3_input_validation_output_encoding.md` | Allow-list validation, canonicalization, mass assignment, parameterized SQL, path traversal, XSS, CSP |
| `04_ceng472_future_secure_coding_ai_quantum.md` | NIST SSDF, OWASP ASVS, memory safety, SBOM, Zero Trust, prompt injection, secure RAG, PQC |
| `05_owasp_top10_cwe25_secure_coding_guide.md` | OWASP Top 10 & CWE Top 25 code-level mitigations (IDOR, SQLi, XSS, CSRF, SSRF, deserialization) |
| `06_scripting_languages_python_security.md` | Python secure scripting (`subprocess(..., shell=False)`, `pathlib.resolve()`, `yaml.safe_load`, `secrets`) |
| `07_scripting_languages_bash_powershell_security.md` | Bash (`set -euo pipefail`, strict quoting, `mktemp`) & PowerShell (`-LiteralPath`, avoiding `Invoke-Expression`) |
| `08_secure_rag_prompt_injection_ollama_patterns.md` | Stage-separated secure RAG design, prompt injection defenses, and bilingual security glossary |
| `09_cwe_static_audit_patterns.md` | Focused static source-to-sink patterns & remediation snippets for all 8 priority CWE categories |

---

## 2. Deliverable Package Layout (`rag.zip`)

Extracting `rag.zip` (or cloning the repository) provides a complete runnable workspace:

```text
ollama/
├── README.md                    # Project overview, architecture, metrics, and quick start
├── HOW_TO_IMPLEMENT.md          # This technical setup, embedding, and verification guide
├── USER_GUIDE.md                # Practical walkthrough for Web UI and CLI usage
├── LICENSE                      # MIT License
├── Modelfile                    # Custom CPU-friendly Ollama model definition (secscript-rag)
├── requirements.txt             # Minimal Python dependencies (no PyTorch/CUDA bloat)
├── docker-compose.yml           # Optional Open WebUI Docker configuration connected to local Ollama
├── setup_wsl.sh                 # Automated Ubuntu / WSL / Linux setup & embedding script
├── setup_windows.ps1            # Automated Windows PowerShell setup & embedding script
├── audit_engine/                # Core AST/JS static analyzer, prompt guard, RAG advisor, Ollama auditor, verifier, reporter
├── web_ui/                      # Browser-based Streamlit security dashboard (localhost:8501)
├── rag_engine/                  # Portable Hybrid Dense + BM25 RRF vector store, chunker, embedder, SSRF/path guards
├── knowledge_base/              # 9 curated Markdown security & CWE documents
├── vector_store/                # Pre-indexed 248-chunk bge-m3 portable vector store (ready to query immediately)
├── demo_examples/               # 5 documented Python demo fixtures + PRESENTATION_GUIDE.md
├── evaluation/                  # Separate dev & held-out labeled suites + Precision/Recall/F1 evaluator
└── tests/                       # 32 automated unit, security, robustness, prompt injection, and Web UI tests
```

---

## 3. Installation & Setup

### Option A — Standard Cross-Platform Setup (Windows / Linux / macOS)

1. **Clone the repository** (or extract `rag.zip`):
   ```bash
   git clone https://github.com/TurkayAydogan/ollama.git
   cd ollama
   ```

2. **Create a virtual environment (recommended) and install Python dependencies:**
   ```bash
   python -m venv .venv
   # Linux/macOS/WSL:
   source .venv/bin/activate
   # Windows PowerShell:
   # .\.venv\Scripts\Activate.ps1

   python -m pip install -r requirements.txt
   ```

3. **Install Ollama and pull local models** (from [https://ollama.com](https://ollama.com)):
   ```bash
   ollama pull qwen2.5:3b
   ollama pull bge-m3
   ollama create secscript-rag -f Modelfile
   ollama list
   ```
   *(For very low-RAM CPU machines, you may substitute `ollama pull nomic-embed-text`.)*

4. **(Optional) Rebuild the local RAG vector store from `knowledge_base/`:**  
   A pre-built `bge-m3` index is already included in `vector_store/`. To re-embed after editing or adding documents:
   ```bash
   python -m rag_engine.ingest --kb ./knowledge_base --out ./vector_store --embed-model bge-m3 --cpu-only
   ```

### Option B — Automated One-Command Setup Scripts

- **Ubuntu / WSL / Linux:**
  ```bash
  chmod +x setup_wsl.sh
  ./setup_wsl.sh                   # Default: bge-m3 + qwen2.5:3b
  # Low-RAM alternative:
  ./setup_wsl.sh nomic-embed-text qwen2.5:3b
  ```

- **Windows PowerShell:**
  ```powershell
  Set-ExecutionPolicy -Scope Process Bypass
  .\setup_windows.ps1              # Add -CpuOnly to force CPU-only embedding
  ```

---

## 4. Running the Application

### 4.1 Browser-Based Web UI (Primary Interface — Streamlit)

```bash
python -m streamlit run web_ui/app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
```

Open **`http://127.0.0.1:8501`** in any browser:
- Paste arbitrary Python, JavaScript, or TypeScript source code into **Source Code Editor**, or upload one or more source files.
- Choose **Fast Scan (Deterministic + RAG)** or **Deep Scan (+ Local Ollama AI)**.
- Toggle **Force CPU-Only Ollama (`num_gpu=0`)** to run inference strictly on CPU.
- After each scan finishes, inputs reset automatically and results appear in separate numbered tabs (**Report #1**, **Report #2**, ...), each with dedicated **Export (JSON)** and **Export (Markdown)** buttons.

### 4.2 Command-Line Code & Directory Scanner (CLI)

```bash
# Fast Scan across an entire directory (deterministic AST/taint + local RAG)
python -m audit_engine demo_examples/ --mode fast

# Deep Scan on a single file with local Ollama + JSON/Markdown report export
python -m audit_engine demo_examples/05_prompt_injection_attack.py --mode deep --md-out reports/audit.md --json-out reports/audit.json

# Force CPU-only Ollama inference
python -m audit_engine demo_examples/01_sqli_vulnerable.py --mode deep --cpu-only
```

### 4.3 Optional: Docker Open WebUI Integration (Legacy / Knowledge Q&A)

If you also wish to browse the course knowledge base via Docker Open WebUI:
```bash
export WEBUI_SECRET_KEY="$(openssl rand -hex 32)"
docker compose up -d
```
Open `http://localhost:3000`, upload `knowledge_base/*.md` under **Workspace → Knowledge**, and attach it to `secscript-rag:latest`. *(Note: On newer Open WebUI releases, set `Function Calling = legacy` and disable `Built-in Tools` on 3B models to prevent tool-calling conflicts.)*

---

## 5. Verification, Testing & Benchmarking

### Automated Unit, Security, Robustness & Web UI Tests
```bash
python -m unittest discover -s tests -v
```
Expected result: **`32 / 32 PASS`** (covering Python AST parsing, all 8 CWE categories, safe-code recognition, JavaScript/TypeScript scanning, independent verification & deduplication, prompt injection isolation across comments/docstrings/strings/filenames/RAG chunks, Ollama/RAG failure handling, SSRF/path-traversal boundaries, and live Streamlit `AppTest` integration scenarios A–H).

### Labeled Security Audit Evaluation (Precision / Recall / F1)
```bash
# Development fixture suite (10 files)
python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_dev --mode fast

# Held-out evaluation suite (10 unseen files)
python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_eval --mode fast

# Live Ollama Deep Scan benchmark on held-out files
python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_eval --mode deep --limit 2
```

### Rebuilding the Portable `rag.zip` Archive
```bash
python scripts/package_rag_zip.py
```

---

## 6. Security & Offline Guarantees

- **100% Offline After Initial Setup:** Once Python packages and Ollama models are installed locally, no external network calls are made during scanning, RAG retrieval, Deep Scan generation, or Web UI rendering.
- **No Code Execution:** Analyzed source code is never executed or imported (`ast.parse` and text/token scanning only).
- **SSRF Defense (`CWE-918`):** Ollama API endpoints are validated against an allow-list (`127.0.0.1`, `localhost`, `::1`, `host.docker.internal`, private WSL/Docker bridge IPs); public hosts and cloud metadata endpoints (`169.254.169.254`) are blocked.
- **Path Traversal & Input Budgets (`CWE-22`):** Uploaded filenames are sanitized, directory scans enforce canonical `is_relative_to()` containment, and inputs are bounded (`512 KB` per file, `50` files per scan).
- **Safe UI Rendering:** All untrusted source code, alerts, and explanations are rendered via safe text/code widgets without `unsafe_allow_html=True`.

---

## 7. Troubleshooting

| Issue | Likely Cause | Resolution |
| --- | --- | --- |
| `Ollama unavailable` notice during Deep Scan | Local Ollama service is not running | Start the Ollama desktop app or run `ollama serve` in a separate terminal. Fast Scan continues working regardless. |
| `secscript-rag` model not found | Custom `Modelfile` not yet built | Run `ollama create secscript-rag -f Modelfile` (or leave default fallback `qwen2.5:3b`). |
| `Vector store incomplete` | `vector_store/` files missing or removed | Rebuild via `python -m rag_engine.ingest --kb ./knowledge_base --out ./vector_store --embed-model bge-m3`. |
| Low RAM on CPU-only machine (≤ 8 GB) | `bge-m3` + 3B LLM loaded simultaneously | Re-index with `nomic-embed-text` (`~274 MB`) or use **Fast Scan** mode for rapid deterministic + RAG auditing. |
| `setup_wsl.sh` line-ending error (`\r`) | Windows CRLF conversion | Run `sed -i 's/\r$//' setup_wsl.sh` before executing in Linux/WSL. |
