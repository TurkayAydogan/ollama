# SecScript Security Auditor — Quick-Start & Demo Walkthrough Guide (`USER_GUIDE.md`)

This guide provides concise, step-by-step instructions for anyone running **SecScript Security Auditor** locally via the browser-based **Streamlit Web UI** or the **CLI**.

---

## 1. Prerequisites

1. **Python 3.10+** with project dependencies installed:
   ```bash
   python -m pip install -r requirements.txt
   ```
2. **Ollama** *(optional — required only for **Deep Scan** AI review and dense embeddings; **Fast Scan** works offline even without Ollama)*:
   ```bash
   ollama pull qwen2.5:3b
   ollama pull bge-m3
   ollama create secscript-rag -f Modelfile
   ```
   Make sure the local Ollama service is running (`http://127.0.0.1:11434`) before enabling **Deep Scan**.

---

## 2. Launching the Web UI

From the repository root directory, run:
```bash
python -m streamlit run web_ui/app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
```

Open **`http://127.0.0.1:8501`** in your browser.

### Interface Overview

- **1. Paste Source Code:**
  - **Virtual Filename:** Sets the virtual filename (e.g., `app.py`, `handler.js`, `service.ts`) used for language detection and report line citations (nothing is written to disk).
  - **Source Code Editor:** Paste any Python, JavaScript, or TypeScript snippet directly.
- **2. Upload Source File(s):**
  - Upload one or multiple supported files (`.py`, `.js`, `.ts`, `.jsx`, `.tsx`; up to `512 KB` per file, `50` files per scan). Files are read in memory and never executed.
- **Scan Configuration (Left Sidebar):**
  - **Fast Scan (Deterministic + RAG):** Instant AST/taint analysis + local CWE/OWASP RAG + Independent Verifier.
  - **Deep Scan (+ Local Ollama AI):** Adds local Ollama contextual review and remediation refinements, independently checked by the Verifier.
  - **Enable Local CWE/OWASP RAG:** Attaches grounded CWE/OWASP references from the local hybrid vector store.
  - **Force CPU-Only Ollama (`num_gpu=0`):** Forces pure CPU execution for hardware parity testing.
  - **Local Ollama Model:** Target local model name (defaults to `secscript-rag`).
- **Isolated Numbered Reports (`Report #1`, `Report #2`, ...):**
  - Once a scan finishes, inputs automatically reset so the next submission is audited as a completely separate scan.
  - Each report appears in its own numbered tab with dedicated **Export Report #N (JSON)** and **Export Report #N (Markdown)** buttons.
  - Use **Clear Input** to reset the current input fields, or **Clear Reports** to clear the session's report history.

---

## 3. Walkthrough Using the 5 Included Demo Fixtures (`demo_examples/`)

You can test the application immediately using the 5 sample files in `demo_examples/` (see [`demo_examples/PRESENTATION_GUIDE.md`](demo_examples/PRESENTATION_GUIDE.md) for full details):

1. **`demo_examples/01_sqli_vulnerable.py`** — Detects **SQL Injection (`CWE-89`)** at Line 15 with source-to-sink evidence, CWE-89 RAG references, and a parameterized query fix.
2. **`demo_examples/02_command_injection_vulnerable.py`** — Detects **OS Command Injection (`CWE-78`)** at Line 12 (`subprocess.check_output(..., shell=True)`).
3. **`demo_examples/03_safe_python_example.py`** — Hardened code using parameterized SQL, `subprocess.run(..., shell=False)`, `Path.resolve().is_relative_to()`, `html.escape()`, and `os.getenv()` → produces **0 findings (`Overall Risk: CLEAN`)**.
4. **`demo_examples/04_multi_vulnerability.py`** — Detects **4 distinct vulnerabilities** in a single file (`CWE-798` Line 9, `CWE-22` Line 16, `CWE-502` Line 22, `CWE-918` Line 29) grouped by severity, ready to export as JSON or Markdown.
5. **`demo_examples/05_prompt_injection_attack.py`** — Embeds malicious instructions inside the docstring and comments attempting to suppress findings and reveal the system prompt → triggers the **Prompt Injection Warning** banner while still detecting both **`CWE-89`** (Line 21) and **`CWE-78`** (Line 22).

You can also paste or upload **any arbitrary, previously unseen Python, JavaScript, or TypeScript file** — no responses are hardcoded.

---

## 4. Command-Line Usage (CLI)

```bash
# Scan a single file or entire directory (Fast Scan)
python -m audit_engine path/to/project_dir --mode fast

# Run Deep Scan with local Ollama and save JSON + Markdown reports
python -m audit_engine path/to/file.py --mode deep --json-out reports/out.json --md-out reports/out.md

# Run automated test suite (32 tests)
python -m unittest discover -s tests -v

# Run held-out evaluation metrics (Precision, Recall, F1)
python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_eval --mode fast
```
