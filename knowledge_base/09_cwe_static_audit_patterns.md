# CWE Static Code Auditing & Remediation Patterns (Python & JavaScript/TypeScript)

**Scope:** Focused defensive source-code auditing reference for the 8 core vulnerability classes prioritized in SecScript Security Auditor (`CWE-89`, `CWE-78`, `CWE-22`, `CWE-79`, `CWE-502`, `CWE-918`, `CWE-94`, `CWE-798`).

---

## CWE-89 — SQL Injection

### Source-to-Sink Pattern
Untrusted user input (HTTP parameters, CLI args, function parameters from web handlers) is concatenated or formatted (`f"..."`, `+`, `%`, `.format()`, JS template literals `` `${x}` ``) directly into a SQL query string passed to `cursor.execute()`, `conn.execute()`, `session.execute(text(...))`, or `db.query()`.

### Defensive Remediation
- **Python:** Use DB-API parameterized queries with `?` or `%s` placeholders:
  `cursor.execute("SELECT id, email FROM users WHERE username = ?", (username,))`
- **JavaScript/TypeScript:** Use bound parameters (`$1`, `?`):
  `await db.query("SELECT id, email FROM users WHERE username = $1", [username]);`
- Never interpolate table/column identifiers without strict static allow-list mapping.

---

## CWE-78 — OS Command Injection

### Source-to-Sink Pattern
Untrusted input reaches shell-invoking APIs: `os.system()`, `os.popen()`, `subprocess.run(..., shell=True)`, `subprocess.Popen(["sh", "-c", ...])`, or Node.js `child_process.exec()` / `execSync()`.

### Defensive Remediation
- **Python:** Prefer native library APIs first. When an external process is unavoidable, pass an argument list with `shell=False`:
  `subprocess.run(["/usr/bin/ping", "-c", "1", validated_host], shell=False, check=True)`
- **JavaScript/TypeScript:** Use `execFile` or `spawn` with an argument array and `shell: false`.
- Validate input characters against a strict allow-list regex before passing arguments.

---

## CWE-22 — Path Traversal

### Source-to-Sink Pattern
Untrusted filenames or relative paths flow into `open()`, `Path(...).read_text()`, `send_file()`, `shutil.copy()`, or Node.js `fs.readFile()` without canonical base-directory confinement.

### Defensive Remediation
- **Python:** Resolve both base directory and target path, then verify containment:
  `base = Path(STORAGE_DIR).resolve(); target = (base / filename).resolve(); assert target.is_relative_to(base)`
- Strip directory components with `os.path.basename()` or `werkzeug.utils.secure_filename()` when only flat filenames are allowed.
- **JavaScript/TypeScript:** Resolve via `path.resolve(baseDir, name)` and verify `resolved.startsWith(path.resolve(baseDir) + path.sep)`.

---

## CWE-79 — Cross-Site Scripting (XSS)

### Source-to-Sink Pattern
Untrusted input is interpolated directly into HTML responses (`f"<div>{user_input}</div>"`), Flask `render_template_string()`, `Markup()`, Django `mark_safe()`, Express `res.send("<h1>" + x + "</h1>")`, or DOM sinks (`innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`).

### Defensive Remediation
- **Python:** Render through auto-escaping template files (`render_template("view.html", item=data)`) or escape explicitly with `html.escape(value, quote=True)`.
- **JavaScript/TypeScript:** Use `element.textContent` instead of `innerHTML`; sanitize rich HTML strictly with DOMPurify and enforce a strong Content-Security-Policy (CSP).

---

## CWE-502 — Unsafe Deserialization

### Source-to-Sink Pattern
Untrusted byte streams or payloads are passed to `pickle.loads()`, `pickle.load()`, `marshal.loads()`, `shelve.open()`, or `yaml.load(data)` without `SafeLoader`.

### Defensive Remediation
- Replace binary/object serializers with safe data-only formats such as `json.loads()` paired with strict schema validation (e.g., Pydantic).
- For YAML, always use `yaml.safe_load(data)` or `yaml.load(data, Loader=yaml.SafeLoader)`.

---

## CWE-918 — Server-Side Request Forgery (SSRF)

### Source-to-Sink Pattern
User-supplied URLs or hostnames reach server-side HTTP clients (`requests.get`, `urllib.request.urlopen`, `httpx.get`, `fetch`, `axios.get`) without scheme, host allow-list, and IP-range validation.

### Defensive Remediation
- Parse URLs with `urllib.parse.urlparse()` / `new URL()`.
- Enforce `https` scheme and check the hostname against an explicit allow-list.
- Resolve DNS and reject loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, and cloud metadata link-local addresses (`169.254.0.0/16`).

---

## CWE-94 — Code Injection / Dangerous Eval

### Source-to-Sink Pattern
Dynamic or untrusted expressions are passed to `eval()`, `exec()`, `compile()`, or JavaScript `eval()` / `new Function()`.

### Defensive Remediation
- Never pass user-controlled input to dynamic code evaluators.
- Use `ast.literal_eval()` (Python) or `JSON.parse()` (JavaScript) for structured literal parsing, and explicit dictionary dispatch maps for selecting allowed operations.

---

## CWE-798 — Hardcoded Credentials & Secrets

### Source-to-Sink Pattern
API keys, passwords, JWT signing secrets, cloud access keys (`AKIA...`), GitHub tokens (`ghp_...`), or PEM private key blocks are committed as string literals in source code.

### Defensive Remediation
- Revoke and rotate any exposed credential immediately.
- Load secrets exclusively at runtime via environment variables (`os.environ.get()`, `process.env`) or a dedicated secrets vault, and add `.env` files to `.gitignore`.
