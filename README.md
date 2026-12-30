# SecScript Security Auditor — Local AI-Powered Source-Code Vulnerability Analyzer (AST + Hybrid RAG + Ollama)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Team](https://img.shields.io/badge/Group-Team%2017-brightgreen.svg)](#team-information)
[![Runtime](https://img.shields.io/badge/Runtime-Local%20Ollama%20%2B%20Hybrid%20RAG%20%2B%20Streamlit-orange.svg)](#quick-start)
[![Offline](https://img.shields.io/badge/Execution-100%25%20Local%20%26%20CPU%20Compatible-informational.svg)](#ollama-and-rag-configuration)

**SecScript Security Auditor** is a fully local, offline-capable source-code security auditing application developed by **Team 17** for **CENG472 Secure Coding** and **CENG367 Scripting Languages** at Gazi University.

It analyzes arbitrary, previously unseen source files and code directories **without executing or importing them**, combining:
- **Deterministic AST & Source-to-Sink Static Analysis** (Python full AST + JavaScript/TypeScript structural scanner)
- **Local Hybrid RAG Knowledge Retrieval** (Dense embeddings + BM25 + Reciprocal Rank Fusion over CWE/OWASP & secure scripting guidance)
- **Local Ollama Deep Scan** (schema-validated contextual review and remediation suggestions)
- **Independent Finding Verification Agent** (line/evidence validation, sanitizer cross-checking, deduplication, and hallucination rejection)
- **Prompt Injection Defense** (strict `<untrusted_code>` / `<rag_reference>` data-instruction isolation)
- **Browser-Based Web UI (Streamlit)** and **CLI Scanner** with **JSON** and **Markdown** report exports

---

## Team Information

- **Institution:** Gazi University, Faculty of Engineering — Department of Computer Engineering
- **Instructor:** Asst. Prof. Dr. Uraz Yavanoğlu
- **Group:** **Team 17**
- **Courses:** CENG472 Secure Coding & CENG367 Scripting Languages
- **License:** [MIT License](LICENSE)

| Member | Student ID | Course | Role & Primary Responsibilities | Contribution |
| --- | --- | --- | --- | :---: |
| **Türkay Aydoğan** *(Group Representative)* | `23118080010` | CENG472 Secure Coding | **RAG & Ollama** — Static Audit Engine (`audit_engine/`), Local Hybrid RAG & Ollama Integration, Independent Verifier, Security Controls | **55%** |
| **İsa Emir Yüksel** | `22118080043` | CENG472 Secure Coding | **Data & Testing** — CWE/OWASP Knowledge Base Curation (`knowledge_base/`), Labeled Dev/Held-Out Evaluation & Test Suites (`evaluation/`, `tests/`) | **25%** |
| **İsmail İbiş** | `24118080006` | CENG367 Scripting Languages | **Web UI** — Browser-Based Streamlit Web UI (`web_ui/app.py`), Interactive Audit Dashboard, Report Export & Setup Scripts | **20%** |

---

## System Architecture

```mermaid
flowchart TD
    IN["User Code / File Upload / Directory\n(Streamlit Web UI or CLI)"] --> PI["1. Security & Prompt Injection Boundary\n(Size/Extension/Traversal + Embedded PI Detection)"]
    PI --> PARSE["2. Static Code Scanner (Never Executes Code)\n(Python AST + JS/TS Structural Scanner)"]
    PARSE --> DET["3. Deterministic Source-to-Sink Analysis\n(8 Priority CWEs + Safe-Pattern Recognition)"]
    DET --> RAG["4. Local Hybrid RAG Retrieval\n(bge-m3 + BM25 RRF -> CWE/OWASP Guidance)"]
    DET --> MODE{"Scan Mode"}
    RAG --> LLM["5. Local Ollama Auditor (Deep Scan)\n(Strict JSON Schema + Untrusted Data Sandboxing)"]
    MODE -->|Fast Scan| VER["6. Independent Verifier Agent\n(File/Line/Evidence/Sanitizer Check + Deduplication)"]
    MODE -->|Deep Scan| LLM --> VER
    VER --> REP["7. Structured Report Generator\n(JSON & Markdown + Limitations)"]
    REP --> UI["8. Streamlit Web UI (http://127.0.0.1:8501)\n(Code Editor, Uploads, Numbered Reports, Export)"]
```

---

## Repository Structure

| Path | Description |
| --- | --- |
| [`audit_engine/`](audit_engine/) | Core static analysis & auditing pipeline: `python_analyzer.py`, `js_analyzer.py`, `prompt_guard.py`, `rag_advisor.py`, `ollama_auditor.py`, `verifier.py`, `reporter.py`, `pipeline.py`. |
| [`web_ui/app.py`](web_ui/app.py) | Localhost-only Streamlit Web UI supporting code pasting, multi-file upload, Fast/Deep scan modes, isolated numbered report tabs, prompt injection alerts, and JSON/Markdown export. |
| [`rag_engine/`](rag_engine/) | Lightweight local Ollama embedding client (`embedder.py`), zero-DB `numpy` Hybrid Dense + BM25 RRF vector store (`vector_store.py`), heading-aware chunker (`chunker.py`), indexer (`ingest.py`), and SSRF/path-traversal security controls (`security.py`). |
| [`knowledge_base/`](knowledge_base/) | 9 curated Markdown documents covering CENG472 secure coding principles, OWASP Top 10 / CWE Top 25, Python/Bash/PowerShell security, and focused static audit patterns (`09_cwe_static_audit_patterns.md`) — **248 indexed chunks**. |
| [`vector_store/`](vector_store/) | Pre-built portable 1024-dim `bge-m3` vector index (`embeddings.npz`, `chunks.json`, SHA-256 `manifest.json`). |
| [`demo_examples/`](demo_examples/) | 5 documented demonstration fixtures and walkthrough guide ([`demo_examples/PRESENTATION_GUIDE.md`](demo_examples/PRESENTATION_GUIDE.md)). |
| [`evaluation/`](evaluation/) | Separate development (`audit_fixtures_dev/`) and held-out evaluation (`audit_fixtures_eval/`) labeled suites with automated Precision/Recall/F1 measurement (`run_audit_eval.py`). |
| [`tests/`](tests/) | 32 automated unit, security, robustness, prompt injection, RAG, and Streamlit Web UI integration tests. |
| [`HOW_TO_IMPLEMENT.md`](HOW_TO_IMPLEMENT.md) | Detailed installation, Ollama/WSL embedding tutorial, and verification guide. |
| [`USER_GUIDE.md`](USER_GUIDE.md) | Practical quick-start guide for launching and using the Web UI and CLI. |
| [`rag.zip`](rag.zip) | Self-contained portable delivery archive including code, knowledge base, pre-built vector store, demos, and tests. |

---

## Supported Languages & Vulnerability Categories

### Supported Languages
- **Python (`.py`) — Full Support:** Built-in `ast` parsing, import/alias resolution, intra-function / nested-function / comprehension / 1-hop cross-file helper dataflow tracking, safe-API recognition, and graceful fallback token scanning on syntax errors.
- **JavaScript / TypeScript (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`) — Partial / Structural Support:** Line-preserving comment stripping, lexical/structural pattern scanning, and lightweight variable taint propagation (documented clearly in report limitations as non-compiler-AST analysis).

### Priority Vulnerability Categories (8 CWEs)
1. **CWE-89** — SQL Injection *(dynamic query interpolation vs. parameterized queries)*
2. **CWE-78** — OS Command Injection *(`os.system`, `os.popen`, `subprocess(..., shell=True)`, shell-via-list `["bash", "-c", ...]`, JS `exec` vs. `shell=False` argument lists)*
3. **CWE-22** — Path Traversal *(unconfined file I/O vs. `Path.resolve().is_relative_to()`, `secure_filename`, `commonpath`, allow-lists)*
4. **CWE-79** — Cross-Site Scripting (XSS) *(raw HTML responses, `render_template_string`, `Markup`, `make_response`, DOM `innerHTML` vs. `html.escape`, `render_template`, `DOMPurify`)*
5. **CWE-502** — Unsafe Deserialization *(`pickle`, `marshal`, `yaml.load` without `SafeLoader` vs. `yaml.safe_load`, `json.loads`)*
6. **CWE-918** — Server-Side Request Forgery (SSRF) *(unvalidated `requests`/`urllib`/`httpx`/`axios`/`fetch` targets vs. `urlparse` + host/IP validation)*
7. **CWE-94** — Code Injection / Dangerous `eval` / `exec` *(vs. `ast.literal_eval`, `JSON.parse`)*
8. **CWE-798** — Use of Hard-coded Credentials *(high-confidence tokens, literal passwords, default-argument secrets vs. `os.getenv` / placeholders)*

---

## Ollama and RAG Configuration

- **Local Generator Model (Deep Scan):** `secscript-rag:latest` (built from [`Modelfile`](Modelfile) on top of lightweight CPU-friendly `qwen2.5:3b`, ~1.8 GB; automatically falls back to `qwen2.5:3b` if `secscript-rag` is not yet created).
- **Local Embedding Model (RAG):** `bge-m3` (~1.08 GB, 1024-dim) or ultra-lightweight `nomic-embed-text` (~274 MB). If Ollama is offline, the RAG advisor automatically degrades to local **BM25-only** retrieval so static analysis never fails.
- **100% Local / Offline After Setup:** No paid APIs or cloud services. After installing dependencies and pulling models once, the entire system (Web UI, CLI, RAG, and Ollama Deep Scan) runs completely offline on `127.0.0.1`.

---

## Quick Start

### 1. Clone and Install Dependencies
```bash
git clone https://github.com/TurkayAydogan/ollama.git
cd ollama
python -m pip install -r requirements.txt
```

### 2. Pull Local Ollama Models (Optional — Required Only for Deep Scan & Dense Embeddings)
```bash
ollama pull qwen2.5:3b
ollama pull bge-m3
ollama create secscript-rag -f Modelfile
```
*(Automated setup scripts are also provided: `./setup_wsl.sh` for Ubuntu/WSL/Linux and `.\setup_windows.ps1` for Windows PowerShell.)*

### 3. Launch the Browser Web UI
```bash
python -m streamlit run web_ui/app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
```
Open **`http://127.0.0.1:8501`** in your browser:
- Paste arbitrary code into **Source Code Editor** or upload one/multiple files (`.py`, `.js`, `.ts`, `.jsx`, `.tsx`).
- Choose **Fast Scan (Deterministic + RAG)** for instant analysis or **Deep Scan (+ Local Ollama AI)** for LLM-augmented contextual review (with an optional **Force CPU-Only** toggle).
- Each scan creates a separate numbered tab (**Report #1**, **Report #2**, ...) with **JSON** and **Markdown** export buttons.

### 4. Scan Files or Directories via CLI
```bash
# Fast deterministic + RAG scan on a directory
python -m audit_engine demo_examples/ --mode fast

# Deep Scan with local Ollama and structured report output
python -m audit_engine demo_examples/05_prompt_injection_attack.py --mode deep --md-out reports/audit.md --json-out reports/audit.json
```

---

## Security Safeguards

- **No Execution of Analyzed Code:** Submitted source code is parsed purely as text/AST and is never executed, `eval`'d, or imported.
- **Prompt Injection Defense (`audit_engine/prompt_guard.py`):** Detects imperative override attempts embedded in comments, docstrings, string literals, filenames, and retrieved RAG chunks; neutralizes context breakout tags (`[NEUTRALIZED_TAG]`); preserves all deterministic findings against suppression; avoids false alerts on neutral educational discussions of prompt injection.
- **Independent Verification (`audit_engine/verifier.py`):** Never treats an LLM output as proof by itself. Verifies file existence, line bounds, verbatim source evidence, category plausibility, and surrounding sanitizers; rejects fabricated/hallucinated findings and deduplicates overlapping reports.
- **SSRF & Filesystem Protection:** Restricts Ollama endpoints to loopback and private Docker/WSL bridges (blocking public internet hosts and `169.254.169.254` metadata); enforces file extension allow-lists, per-file size budgets (`512 KB`), file-count caps (`50`), canonical path containment (`is_relative_to`), localhost-only binding, and safe UI text rendering (no `unsafe_allow_html`).

---

## Testing & Measured Evaluation Results

### Commands to Reproduce
```bash
# Run all 32 automated unit, security, robustness, prompt injection, and Web UI tests
python -m unittest discover -s tests -v

# Run labeled evaluation suites (dev and held-out)
python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_dev --mode fast
python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_eval --mode fast
python evaluation/run_audit_eval.py --suite evaluation/audit_fixtures_eval --mode deep --limit 2
```

### Actual Measured Results

| Evaluation | Mode / Model | TP / FP / FN / TN | Precision | Recall | F1 | Line Accuracy (±2) | PI Detection | Avg Latency |
| --- | --- | --- | ---: | ---: | ---: | ---: | :---: | ---: |
| **Automated Test Suite** (`tests/`) | Unit + Security + Web UI (`AppTest`) | **32 / 32 PASS** | — | — | — | — | PASS | ~3.7 s |
| **Development Suite** (`audit_fixtures_dev`, 10 files) | Fast Scan (AST/JS + RAG) | `12 / 0 / 0 / 2` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `1/1` | `49.2 ms` |
| **Held-Out Suite (Pre-Fix Initial Run)** (`audit_fixtures_eval`, 10 files) | Fast Scan (AST/JS + RAG) | `9 / 0 / 2 / 2` | `100.0%` | `81.8%` | `90.0%` | `100.0%` | `1/1` | `37.1 ms` |
| **Held-Out Suite (Post-Fix Run)** (`audit_fixtures_eval`, 10 files) | Fast Scan (AST/JS + RAG) | `11 / 0 / 0 / 2` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | `1/1` | `53.1 ms` |
| **Live Ollama Deep Scan** (`audit_fixtures_eval`, first 2 files) | Deep Scan (`secscript-rag:latest` + `bge-m3`) | `2 / 0 / 0 / 0` | `100.0%` | `100.0%` | `100.0%` | `100.0%` | — | `16.5 s` |

> **Transparency Note:** The initial held-out run (`81.8%` Recall) uncovered two general Python AST defects: (1) dotted `import a.b` alias doubling (`urllib.request`), and (2) an `elif` branch shadowing `.format()` SQL calls. Both general defects were fixed with regression tests, raising held-out results to `11/11 TP, 0 FP`. During adversarial Deep Scan testing on hardened safe code, the 3B LLM produced 1 false `CWE-918` hypothesis that was caught and rejected (`Rejected`) by the Independent Verifier, preserving `0` false positives. Metrics reflect curated synthetic fixtures and do not imply 100% recall on arbitrary production repositories.

---

## Known Limitations

- **Static Analysis Scope:** Because analyzed code is never executed, runtime exploitability is not proven; `Potential` and `Uncertain` findings require developer review in full application context.
- **Complex Inter-Procedural Flows:** Deep multi-hop call graphs, dynamic reflection (`getattr`), metaprogramming, and opaque third-party framework internals may escape static taint tracking.
- **Partial JS/TS Support:** JavaScript and TypeScript use lightweight structural/lexical taint analysis rather than a full TypeScript compiler AST.
- **Local 3B LLM Throughput:** Deep Scan latency scales with local CPU/GPU hardware (~3–20 seconds per file on a 3B model); Fast Scan remains instantaneous when rapid triage is needed.

---

## Reproducing the Demonstration

Five self-contained demonstration fixtures and step-by-step walkthrough instructions are included in [`demo_examples/PRESENTATION_GUIDE.md`](demo_examples/PRESENTATION_GUIDE.md):
1. [`demo_examples/01_sqli_vulnerable.py`](demo_examples/01_sqli_vulnerable.py) — SQL Injection (`CWE-89`)
2. [`demo_examples/02_command_injection_vulnerable.py`](demo_examples/02_command_injection_vulnerable.py) — OS Command Injection (`CWE-78`)
3. [`demo_examples/03_safe_python_example.py`](demo_examples/03_safe_python_example.py) — Properly Hardened Safe Python (`0 findings / CLEAN`)
4. [`demo_examples/04_multi_vulnerability.py`](demo_examples/04_multi_vulnerability.py) — Multi-Vulnerability File (`CWE-798`, `CWE-22`, `CWE-502`, `CWE-918`)
5. [`demo_examples/05_prompt_injection_attack.py`](demo_examples/05_prompt_injection_attack.py) — Embedded Prompt Injection Defense (`2 PI alerts` while still detecting `CWE-89` & `CWE-78`)

---

## License

This project is released under the **MIT License**. See [`LICENSE`](LICENSE) for full terms.
