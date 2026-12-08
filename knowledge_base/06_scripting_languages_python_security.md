# Secure Scripting Languages Guide — Python Security & Safe Automation

**Course Alignment:** Scripting Languages & CENG472 Secure Coding  
**Topics / Konular:** Python Güvenli Betik Yazımı (Secure Python Scripting), Command Injection (`subprocess`), Path Traversal (`pathlib`), Safe Serialization (`json`, `yaml.safe_load`, `pickle` risks), `eval`/`exec` Avoidance, Cryptographic Randomness (`secrets`), Timing-Safe Comparisons (`hmac.compare_digest`), Regex DoS (ReDoS), Temp Files (`tempfile`), Dependency Pinning & Static Analysis (`bandit`, `pip-audit`).

---

## 1. Preventing OS Command Injection in Python (`subprocess` & `shlex`)

One of the most critical vulnerabilities in scripting languages is **OS Command Injection (CWE-78)** caused by invoking system commands through a shell with interpolated user input (`os.system`, `os.popen`, or `subprocess.run(..., shell=True)`).

### Rules for Safe Subprocess Execution
1. **Never use `os.system()` or `shell=True`** with dynamic arguments.
2. Always pass commands as an **argument list (`list[str]`)** with `shell=False` (the default).
3. Validate arguments against a strict **allow-list** (e.g., allowed flags, safe regex for filenames/hostnames) and use `--` to separate options from positional arguments so inputs starting with `-` cannot cause **Argument Injection (CWE-88)**.
4. Set explicit `timeout` limits to prevent hung processes and Denial of Service.

```python
import re
import subprocess

# VULNERABLE (CWE-78): attacker passes "8.8.8.8; cat /etc/passwd"
def ping_insecure(host: str) -> str:
    return subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)

# SECURE: strict allow-list validation + list args + shell=False + timeout
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")

def ping_secure(host: str) -> str:
    if not HOST_RE.fullmatch(host) or host.startswith("-"):
        raise ValueError("Invalid host format")
    result = subprocess.run(
        ["ping", "-c", "1", "--", host],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return result.stdout
```

---

## 2. Preventing Path Traversal & Arbitrary File Access (CWE-22)

Scripts that read, export, or archive user-specified files frequently suffer from **Path Traversal (`../../etc/passwd` or `..\Windows\win.ini`)** or symlink escapes.

### Secure Path Resolution Pattern (`pathlib.Path.resolve`)
- Never concatenate raw user filenames onto a base directory string.
- Canonicalize both the base directory and the target path using `.resolve()`.
- Verify containment using `Path.is_relative_to(base_dir)` (Python 3.9+) or `os.path.commonpath([base, target]) == str(base)`.
- Enforce an allow-list of permitted extensions (e.g., `{".md", ".txt", ".json"}`) and enforce a maximum file size before reading into memory.

```python
from pathlib import Path

BASE_DIR = Path("/srv/app/uploads").resolve()
ALLOWED_EXTENSIONS = {".txt", ".md", ".json"}
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB

def read_safe_document(user_filename: str) -> str:
    # Reject null bytes and absolute/parent traversal tricks
    if "\x00" in user_filename:
        raise ValueError("Null byte in filename")
    candidate = (BASE_DIR / user_filename).resolve()
    if not candidate.is_relative_to(BASE_DIR):
        raise PermissionError("Path traversal attempt blocked")
    if candidate.suffix.lower() not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Disallowed extension: {candidate.suffix}")
    if not candidate.is_file() or candidate.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("File missing or exceeds size budget")
    return candidate.read_text(encoding="utf-8")
```

### Safe Archive Extraction (Zip Slip — CWE-22)
When unpacking `.zip` or `.tar` files in Python, never call `zipfile.extractall()` blindly on untrusted archives. Inspect every member path, resolve it against the destination directory, ensure `is_relative_to(dest_dir)`, and enforce total uncompressed size limits (preventing **Zip Bombs / CWE-409**).

---

## 3. Avoiding Code Execution & Unsafe Deserialization (`eval`, `exec`, `pickle`, `yaml`)

| Dangerous Function | Vulnerability (CWE) | Safe Alternative |
| --- | --- | --- |
| `eval(user_str)` / `exec(user_str)` | Arbitrary Code Execution (CWE-94) | `ast.literal_eval()` for literals, or `json.loads()` / explicit parser |
| `pickle.loads(data)` | Insecure Deserialization / RCE (CWE-502) | `json.loads()` + Pydantic / dataclass schema validation |
| `yaml.load(text)` | Arbitrary Python object instantiation (CWE-502) | `yaml.safe_load(text)` |
| `xml.etree.ElementTree.fromstring()` | XXE & Billion Laughs XML DoS (CWE-611, CWE-776) | `defusedxml.ElementTree.fromstring()` |
| `tempfile.mktemp()` | TOCTOU Race Condition (CWE-377) | `tempfile.NamedTemporaryFile()` / `tempfile.TemporaryDirectory()` |

```python
import ast
import json
import yaml

# VULNERABLE: yaml.load with default/UnsafeLoader can execute os.system via !!python/object/apply
# config = yaml.load(raw_yaml, Loader=yaml.Loader)

# SECURE: data-only parsing
config = yaml.safe_load(raw_yaml)
payload = json.loads(raw_json)
literal_val = ast.literal_eval("[1, 2, 3]")
```

---

## 4. Cryptography, Tokens & Constant-Time Comparisons in Python

- **Never use `random`** for passwords, tokens, session IDs, or API keys — Python's Mersenne Twister is predictable (`CWE-330`). Always use the `secrets` module (`secrets.token_hex(32)`, `secrets.token_urlsafe(32)`).
- **Never compare secrets/HMACs with `==`**: string equality short-circuits on the first mismatched byte, enabling timing side-channel attacks (`CWE-208`). Always use `hmac.compare_digest(expected, provided)`.
- **TLS Verification:** Never disable certificate checks with `requests.get(url, verify=False)` in production scripts (`CWE-295`). Always enforce TLS verification and explicit `timeout=(connect, read)` tuples on every HTTP request so scripts cannot hang indefinitely.

```python
import hmac
import secrets
import requests

api_token = secrets.token_urlsafe(32)

def verify_token(provided: str, expected: str) -> bool:
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))

# Always set timeouts and keep verify=True
resp = requests.get("https://api.example.edu/status", timeout=(5, 15), verify=True)
```

---

## 5. Regex Safety (ReDoS), Input Budgets & Resource Limits

- Avoid catastrophic backtracking patterns such as `(a+)+$` or `([a-zA-Z]+)*` on untrusted text (**ReDoS — CWE-1333**).
- Bound input length **before** executing any regular expression (`if len(text) > 2000: raise ValueError(...)`).
- Normalize Unicode inputs (`unicodedata.normalize("NFC", text)`) before validation and comparison, and strip invisible control characters.

---

## 6. Secure Python Packaging, Virtual Environments & SAST Tooling

- Isolate every project inside a virtual environment (`python3 -m venv .venv`) rather than installing packages globally.
- Pin exact versions in `requirements.txt` (or `requirements.lock` with `--hash=sha256:...`) to mitigate dependency confusion and supply-chain hijacking.
- Run automated security checks in CI and locally:
  - **Bandit:** Python static security analyzer (`bandit -r rag_engine/`) — flags `shell=True`, `pickle`, hardcoded passwords, `verify=False`, weak hashes, `assert` in production checks.
  - **pip-audit:** Checks installed Python packages against the PyPA Advisory Database (OSV/CVE).
  - **Ruff (`--select S`):** Ultra-fast linter enforcing flake8-bandit security rules.
