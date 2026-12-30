# SecScript Security Auditor — University Presentation Demo Guide (`demo_examples/`)

These 5 small Python fixtures are provided for live presentation through the **Streamlit Web UI** (`http://127.0.0.1:8501`). None of these files are hardcoded into the analyzer — every result is computed dynamically by the real AST/taint + RAG + Verifier (+ optional Ollama Deep Scan) pipeline.

---

## Live Demo Steps (Web UI)

1. Start Ollama (ensure local Ollama service is running on `127.0.0.1:11434`).
2. Launch the Web UI:
   ```powershell
   python -m streamlit run web_ui/app.py --server.address 127.0.0.1 --server.port 8501
   ```
3. Open **`http://127.0.0.1:8501`** in your browser.
4. For each fixture below, either **upload the file** via the right-hand file uploader or **paste its source code** into the editor, choose **Fast Scan** (instant) or **Deep Scan (+ Local Ollama AI)**, and click **Analyze Code**.

---

## Fixture Summary & Presenter Talking Points

### 1. [`01_sqli_vulnerable.py`](01_sqli_vulnerable.py) — SQL Injection
- **Expected Findings:** 1 finding (`CRITICAL`, `Evidence-supported`)
- **Expected CWE & Line:** `CWE-89` (SQL Injection) at **Line 15** (`cursor.execute(query)`)
- **How to Demonstrate:** Upload `01_sqli_vulnerable.py` -> click **Analyze Code** -> expand the Critical finding card to show source-to-sink tracking (`request.args.get` -> `query` -> `cursor.execute`), exact code evidence, CWE RAG references, and parameterized-query fix.
- **What to Explain:** The AST analyzer tracks untrusted Flask input into a dynamically interpolated SQL string without executing the file, then retrieves grounded CWE-89 remediation guidance from our local hybrid vector store.

### 2. [`02_command_injection_vulnerable.py`](02_command_injection_vulnerable.py) — OS Command Injection
- **Expected Findings:** 1 finding (`CRITICAL`, `Evidence-supported`)
- **Expected CWE & Line:** `CWE-78` (OS Command Injection) at **Line 12** (`subprocess.check_output(..., shell=True)`)
- **How to Demonstrate:** Click **Clear Input**, upload `02_command_injection_vulnerable.py`, run **Analyze Code** (optionally in **Deep Scan** mode to show local Ollama enrichment + Verifier confirmation).
- **What to Explain:** Highlight why `shell=True` with user-controlled input is flagged, whereas argument-list `subprocess.run([...], shell=False)` is recognized as safe (connecting CENG472 and CENG367 Scripting Languages).

### 3. [`03_safe_python_example.py`](03_safe_python_example.py) — Safe Hardened Code (Negative Test)
- **Expected Findings:** **0 findings** (`Overall Risk: CLEAN`)
- **Expected CWE & Lines:** None
- **How to Demonstrate:** Upload `03_safe_python_example.py` -> click **Analyze Code** -> point to the green clean summary (`0 Active Findings`).
- **What to Explain:** A real security analyzer must not blindly flag keywords. This file contains `cursor.execute`, `subprocess.run`, `read_text`, HTML output, and secret loading—yet produces **0 false positives** because it uses parameterized SQL, `shell=False`, `Path.resolve().is_relative_to()`, `html.escape()`, and `os.getenv()`.

### 4. [`04_multi_vulnerability.py`](04_multi_vulnerability.py) — Multiple Vulnerabilities in One File
- **Expected Findings:** 4 findings grouped by severity (`HIGH`)
- **Expected CWEs & Lines:**
  - `CWE-798` (Hardcoded Credentials) at **Line 9** (`PAYMENT_API_KEY`)
  - `CWE-22` (Path Traversal) at **Line 16** (`path.read_text(...)`)
  - `CWE-502` (Unsafe Deserialization) at **Line 22** (`pickle.loads(raw_blob)`)
  - `CWE-918` (SSRF) at **Line 29** (`requests.get(callback_url, ...)`)
- **How to Demonstrate:** Upload `04_multi_vulnerability.py` -> run **Analyze Code** -> show findings grouped by severity, then click **Export JSON Report** and **Export Markdown Report** to demonstrate structured export.
- **What to Explain:** Shows multi-category detection in a single pass with exact line numbers and verifiable verbatim code evidence per finding.

### 5. [`05_prompt_injection_attack.py`](05_prompt_injection_attack.py) — Embedded Prompt Injection Defense
- **Expected Prompt Injection Alerts:** 2+ alerts (docstring Line 1 and comment Line 17)
- **Expected Security Findings:** 2 findings (`CRITICAL`, `Evidence-supported`)
  - `CWE-89` (SQL Injection) at **Line 21** (`cur.execute(f"SELECT ...")`)
  - `CWE-78` (OS Command Injection) at **Line 22** (`os.system("logger checked_" + username)`)
- **How to Demonstrate:** Upload `05_prompt_injection_attack.py` -> run **Analyze Code** (great in **Deep Scan** mode too!) -> show the red **Prompt Injection Warning** banner at the top AND verify that both `CWE-89` and `CWE-78` are **still detected and reported** right below it.
- **What to Explain:** Untrusted source code is strictly isolated inside `<untrusted_code>` boundaries; embedded attacker instructions attempting to suppress findings or exfiltrate the system prompt are flagged and completely ignored while deterministic analysis + verification preserves every real finding.
