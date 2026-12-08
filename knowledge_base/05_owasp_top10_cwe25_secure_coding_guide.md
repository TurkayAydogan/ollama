# OWASP Top 10, CWE Top 25 & Practical Secure Coding Reference Guide

**Course Alignment:** CENG472 Secure Coding and Information Security Systems (Weeks 4–12 Companion)  
**Topics / Konular:** OWASP Top 10, CWE Top 25, Broken Access Control (IDOR/BOLA), Cryptographic Failures, SQL Injection, XSS, CSRF, SSRF, Insecure Deserialization, Authentication & Session Management, Secure Database Access, Rate Limiting, Security Headers, Logging & Monitoring, SAST/DAST.

---

## 1. Broken Access Control (OWASP A01 / CWE-284, CWE-639, CWE-862)

Broken Access Control occurs when authorization checks are missing, bypassed, or enforced only on the client side. A frequent real-world failure is **IDOR (Insecure Direct Object Reference)** or **BOLA (Broken Object Level Authorization)**, where changing an identifier such as `/api/notes/1042` allows one authenticated user to read or edit another user's private record.

### Core Defenses (Yetkilendirme ve Erişim Kontrolü Savunmaları)
- Enforce **Complete Mediation**: verify authorization on the server on every request and every object access, never relying on hidden UI buttons or client-supplied `user_id` fields.
- Bind object queries to the authenticated session subject (`WHERE note_id = ? AND owner_id = ?`).
- Default to **Fail-Closed (Deny by Default)**: if a role check or policy lookup fails or throws an error, deny access.
- Disable directory listing and reject unauthorized CORS origins (`Access-Control-Allow-Origin: *` must never be combined with credentials).

### Vulnerable vs. Secure Example (Python FastAPI / SQL)

```python
# VULNERABLE (CWE-639 IDOR): trusts note_id without checking ownership
@app.get("/api/notes/{note_id}")
def get_note_insecure(note_id: int, current_user: User = Depends(get_current_user)):
    row = db.execute("SELECT id, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    return dict(row)

# SECURE: enforces object-level ownership using server-side authenticated identity
@app.get("/api/notes/{note_id}")
def get_note_secure(note_id: int, current_user: User = Depends(get_current_user)):
    row = db.execute(
        "SELECT id, title, body FROM notes WHERE id = ? AND owner_id = ?",
        (note_id, current_user.id),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Note not found")
    return dict(row)
```

---

## 2. Cryptographic Failures & Secrets Hygiene (OWASP A02 / CWE-327, CWE-328, CWE-798)

Cryptographic failures arise from storing passwords in plaintext or fast hashes (`MD5`, `SHA-1`, raw `SHA-256`), using broken ciphers (`DES`, `RC4`, `AES-ECB`), hardcoding API keys in source repositories, or transmitting sensitive data without TLS 1.2+/1.3.

### Core Defenses (Kriptografi ve Gizli Anahtar Yönetimi)
- **Password Storage:** Use memory-hard adaptive KDFs: **Argon2id** (recommended by OWASP), `scrypt`, or `bcrypt` with per-user cryptographically random salts. Never use plain SHA-256 or MD5 for passwords.
- **Symmetric Encryption:** Use authenticated encryption (**AEAD**) such as **AES-256-GCM** or **ChaCha20-Poly1305** with unique nonces per encryption operation.
- **Randomness:** Generate tokens, session IDs, nonces, and reset links using CSPRNG (`secrets.token_urlsafe(32)` in Python, `crypto.randomBytes(32)` in Node.js), never `random.random()`.
- **Secrets Management:** Never commit secrets to Git. Load credentials from environment variables or a managed secret store (HashiCorp Vault, AWS Secrets Manager, Kubernetes External Secrets) and rotate leaked keys immediately.

---

## 3. Injection Defenses: SQLi, Command Injection, SSTI & LDAPi (OWASP A03 / CWE-89, CWE-78, CWE-79)

Injection happens when untrusted user input is concatenated into an interpreter command (SQL engine, OS shell, HTML/DOM renderer, XML/XPath parser, or template engine) so data becomes executable code.

### SQL Injection (CWE-89)
- Always use **Parameterized Queries / Prepared Statements** (`?`, `%s`, `:param`).
- For dynamic identifiers that cannot be parameterized (such as `ORDER BY` column names or `ASC`/`DESC`), enforce a strict **static allow-list** mapping.
- Apply **Database Least Privilege**: application DB users should only have `SELECT/INSERT/UPDATE/DELETE` on required tables, never `DROP`, `FILE`, or superuser privileges.

```python
# VULNERABLE (CWE-89): string interpolation builds executable SQL
cursor.execute(f"SELECT * FROM notes WHERE title = '{user_title}'")

# SECURE: parameterized query separates SQL code from user data
cursor.execute("SELECT id, title, body FROM notes WHERE title = ?", (user_title,))

# SECURE dynamic sorting via allow-list
ALLOWED_SORT = {"created_at": "created_at", "title": "title"}
sort_col = ALLOWED_SORT.get(user_sort, "created_at")
cursor.execute(f"SELECT id, title FROM notes ORDER BY {sort_col} DESC")
```

### Cross-Site Scripting / XSS (CWE-79) & Content Security Policy (CSP)
- Apply **Context-Aware Output Encoding** at the rendering sink: HTML text escaping, HTML attribute quoting + encoding, URL scheme allow-listing (`https:`, `http:`, `mailto:` — reject `javascript:` and `data:`), and safe DOM APIs (`element.textContent` instead of `innerHTML`).
- If rich HTML is strictly required, sanitize using a maintained allow-list sanitizer (e.g., DOMPurify) after parsing, never custom regex blacklists.
- Deploy **Content-Security-Policy (CSP)** as defense in depth (e.g., `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`).

---

## 4. Authentication, Session Security & CSRF (OWASP A07 / CWE-287, CWE-352, CWE-384)

### Session & Cookie Hardening (Oturum ve Çerez Güvenliği)
- Issue cryptographically random session IDs with at least 128 bits of entropy.
- **Regenerate session IDs** immediately after login and privilege elevation to prevent **Session Fixation (CWE-384)**.
- Set strict cookie flags: `HttpOnly` (blocks JS `document.cookie` theft during XSS), `Secure` (HTTPS only), and `SameSite=Lax` or `SameSite=Strict` (mitigates CSRF).
- Enforce brute-force protection: per-account and per-IP rate limiting, progressive backoff, MFA / WebAuthn Passkeys, and generic login error messages (`"Invalid credentials"`) to prevent account enumeration.
- For **CSRF (CWE-352)** on cookie-authenticated state-changing endpoints (`POST`, `PUT`, `DELETE`), require synchronizer anti-CSRF tokens or verify custom headers plus `SameSite` cookies.

---

## 5. Server-Side Request Forgery (SSRF — OWASP A10 / CWE-918)

SSRF occurs when a server fetches a URL supplied by a user without validating the resolved destination, enabling attackers to reach internal services (`127.0.0.1`, `169.254.169.254` cloud metadata, RFC1918 private networks).

### SSRF Defenses
- Avoid fetching arbitrary user-supplied URLs when a fixed allow-list of domains/endpoints works.
- Parse the URL strictly, allow only `https` (or `http` if explicitly needed), resolve DNS, and **reject all loopback, link-local, multicast, and private IP ranges** (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`).
- Disable automatic HTTP redirects (or re-validate every redirect target against the same IP allow/block policy) to prevent redirect-based SSRF bypasses and DNS rebinding.

---

## 6. Insecure Deserialization & Software Supply Chain (OWASP A08 / CWE-502)

- Never deserialize untrusted data with executable object serializers such as Python `pickle`, `marshal`, `shelve`, `yaml.load()` (without `SafeLoader`), Java `ObjectInputStream`, or PHP `unserialize()`.
- Use data-only formats (**JSON** with strict schema validation via Pydantic/JSON Schema, or **Protocol Buffers**).
- Protect the **Software Supply Chain** (per CENG472 Slide 37–42): maintain an **SBOM** (CycloneDX/SPDX), pin dependencies with cryptographic hashes (`pip --require-hashes`, `package-lock.json`), run automated SCA (`pip-audit`, `npm audit`, Trivy, Dependabot), and verify artifact signatures/provenance (SLSA, Sigstore).

---

## 7. Security Logging, Monitoring & Safe Error Handling (OWASP A09 / CWE-532, CWE-209)

- Log security-relevant events with structured JSON fields: timestamp (UTC ISO-8601), event type, actor/subject ID, source IP, correlation/request ID, target resource, and outcome (`allow`/`deny`).
- **Never log sensitive secrets or PII**: redact passwords, bearer tokens, session cookies, API keys, and private note bodies (`CWE-532`).
- Prevent **Log Injection (CWE-117)** by encoding newlines (`\r`, `\n`) or writing structured JSON logs.
- Return generic, safe error messages externally (`HTTP 500 Internal Server Error` with a correlation ID) while keeping detailed stack traces strictly in protected internal logs (`CWE-209`).

---

## 8. Security Verification: SAST, DAST, SCA & Negative Testing

| Verification Method | When It Runs | What It Catches | Example Tools |
| --- | --- | --- | --- |
| **SAST** (Static Application Security Testing) | IDE / Pull Request / CI | Unsafe sinks (`eval`, `shell=True`, raw SQL concat), tainted data flows | Semgrep, Bandit, CodeQL, SonarQube |
| **SCA** (Software Composition Analysis) | CI / Dependency Updates | Known CVEs in direct & transitive dependencies, license issues | `pip-audit`, Trivy, OWASP Dependency-Check |
| **Secret Scanning** | Pre-commit / CI | Hardcoded tokens, private keys, cloud credentials | Gitleaks, TruffleHog |
| **DAST** (Dynamic Testing) | Staging / Test Environment | Runtime misconfigurations, missing headers, auth bypasses, XSS/SQLi | OWASP ZAP, Nuclei |
| **Negative Unit/Integration Tests** | Every CI Run | Proves unauthorized access, oversized payloads, and traversal paths are rejected | pytest, JUnit, Postman/Newman |
