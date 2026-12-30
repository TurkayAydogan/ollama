"""
Deterministic Static Security Analyzer for JavaScript / TypeScript.

Uses line-preserving comment stripping, function/import extraction, and lightweight
variable taint tracking without executing analyzed code or requiring Node/npm.

Note on scope:
Provides practical structural & source-to-sink coverage for common JS/TS server & DOM
vulnerabilities (CWE-89, CWE-78, CWE-22, CWE-79, CWE-94, CWE-918, CWE-798). Complex
transpiled TypeScript types and deep cross-module call graphs are documented as partial support.
"""

from __future__ import annotations

import re

from rag_engine.security import normalize_text
from .models import CWE_CATALOG, Finding, ParsedContext

JS_IMPORT_RE = re.compile(r"""(?:import\s+.*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""")
JS_FUNC_RE = re.compile(
    r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)|"
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"
)
JS_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=\s*(.+?);?\s*$"
)

JS_USER_INPUT_RE = re.compile(
    r"\b(req\.(query|body|params|headers|cookies)|request\.(query|body|params)|"
    r"window\.location|document\.location|location\.search|URLSearchParams|process\.argv)\b"
)

JS_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("API Secret Key", re.compile(r"\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{20,}\b")),
]

JS_SECRET_VAR_RE = re.compile(
    r"\b(password|passwd|secret_?key|api_?key|auth_?token|access_?token|jwt_?secret|private_?key)\s*[:=]\s*['\"]([^'\"]{6,})['\"]",
    re.I,
)


def _strip_js_comments_preserve_lines(content: str) -> str:
    """Replace JS comments with spaces while keeping exact line numbers intact."""
    result: list[str] = []
    i = 0
    n = len(content)
    in_str: str | None = None
    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        if in_str:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            result.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and content[i] != "\n":
                result.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            result.append("  ")
            while i < n - 1 and not (content[i] == "*" and content[i + 1] == "/"):
                result.append("\n" if content[i] == "\n" else " ")
                i += 1
            if i < n - 1:
                i += 2
                result.append("  ")
            continue
        result.append(ch)
        i += 1
    return "".join(result)


def _contains_tainted_var(expr: str, tainted_vars: set[str]) -> str | None:
    m = JS_USER_INPUT_RE.search(expr)
    if m:
        return m.group(0)
    for var in tainted_vars:
        if re.search(rf"\b{re.escape(var)}\b", expr):
            return var
    return None


def analyze_js_source(filename: str, content: str, language: str = "javascript") -> tuple[ParsedContext, list[Finding]]:
    """Run deterministic lexical & lightweight dataflow security checks on JS/TS source."""
    cleaned = normalize_text(content)
    raw_lines = cleaned.splitlines()
    code_no_comments = _strip_js_comments_preserve_lines(cleaned)
    code_lines = code_no_comments.splitlines()

    imports = sorted(set(JS_IMPORT_RE.findall(code_no_comments)))
    functions: list[dict] = []
    tainted_vars: set[str] = set()
    findings: list[Finding] = []
    seq = 1

    has_path_guard = bool(
        re.search(r"path\.resolve|path\.normalize", code_no_comments)
        and re.search(r"\.startsWith\s*\(|path\.basename", code_no_comments)
    )
    has_ssrf_guard = bool(
        re.search(r"new\s+URL\s*\(", code_no_comments)
        and re.search(r"allowed|allowlist|whitelist|hostname", code_no_comments, re.I)
    )

    def add_finding(
        cwe_id: str,
        title: str,
        line_no: int,
        explanation: str,
        attack_scenario: str,
        remediation: str,
        confidence: float,
        source_var: str | None = None,
        sink_call: str | None = None,
    ) -> None:
        nonlocal seq
        cwe_name, sev = CWE_CATALOG.get(cwe_id, ("Security Vulnerability", "MEDIUM"))
        snippet = raw_lines[line_no - 1].strip() if 1 <= line_no <= len(raw_lines) else ""
        findings.append(
            Finding(
                finding_id=f"JS-{cwe_id}-{seq:03d}",
                file_name=filename,
                language=language,
                title=title,
                cwe_id=cwe_id,
                cwe_name=cwe_name,
                severity=sev,
                confidence=round(confidence, 2),
                line_start=line_no,
                line_end=line_no,
                evidence=snippet,
                explanation=explanation,
                attack_scenario=attack_scenario,
                remediation=remediation,
                verification_status="Evidence-supported" if confidence >= 0.8 else "Potential",
                verification_notes="Detected by deterministic JS/TS structural & taint analyzer.",
                detector="static_js",
                source_var=source_var,
                sink_call=sink_call,
            )
        )
        seq += 1

    for idx, line in enumerate(code_lines, 1):
        # Extract function declarations & seed their params
        fm = JS_FUNC_RE.search(line)
        if fm:
            fname = fm.group(1) or fm.group(3)
            raw_params = fm.group(2) or fm.group(4) or ""
            params = [p.strip().split(":")[0].split("=")[0].strip() for p in raw_params.split(",") if p.strip()]
            functions.append({"name": fname, "line_start": idx, "line_end": idx, "args": params})
            for p in params:
                if p not in ("req", "res", "next", "err") and re.match(r"^[A-Za-z_$][\w$]*$", p):
                    tainted_vars.add(p)

        # Track assignments propagating taint (including destructuring `const { id } = req.query`)
        destr = re.search(r"(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*(.+)", line)
        if destr and _contains_tainted_var(destr.group(2), tainted_vars):
            for v in destr.group(1).split(","):
                vname = v.split(":")[-1].split("=")[0].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", vname):
                    tainted_vars.add(vname)

        am = JS_ASSIGN_RE.match(line)
        if am:
            lhs, rhs = am.group(1), am.group(2)
            if _contains_tainted_var(rhs, tainted_vars) and not re.search(r"\b(Number|parseInt|Boolean|escapeHtml|DOMPurify\.sanitize)\s*\(", rhs):
                tainted_vars.add(lhs)

        # 1. SQL Injection (CWE-89)
        if re.search(r"\.(query|execute)\s*\(", line):
            if (re.search(r"`[^`]*\$\{", line) or re.search(r"\+", line)) and re.search(
                r"\b(SELECT|INSERT|UPDATE|DELETE)\b", line, re.I
            ):
                src = _contains_tainted_var(line, tainted_vars)
                if src:
                    add_finding(
                        "CWE-89",
                        "SQL Injection via dynamic query string",
                        idx,
                        f"Untrusted input (`{src}`) is interpolated directly into a SQL query call.",
                        "Injected SQL syntax can manipulate the query, bypass authentication, or exfiltrate records.",
                        "Use parameterized queries (`db.query('SELECT * FROM users WHERE id = $1', [id])`).",
                        0.90,
                        source_var=src,
                        sink_call="db.query",
                    )

        # 2. OS Command Injection (CWE-78)
        if re.search(r"\b(exec|execSync)\s*\(", line) and not re.search(r"\b(execFile|execFileSync|RegExp)\b", line):
            src = _contains_tainted_var(line, tainted_vars)
            if src:
                add_finding(
                    "CWE-78",
                    "OS Command Injection via shell `exec`/`execSync`",
                    idx,
                    f"Dynamic input (`{src}`) flows into shell command execution.",
                    "An attacker can append shell metacharacters to execute arbitrary system commands.",
                    "Use `execFile`/`spawn` with an argument array and `shell: false`, plus strict allow-list validation.",
                    0.91,
                    source_var=src,
                    sink_call="child_process.exec",
                )

        # 3. Code Injection (CWE-94)
        if re.search(r"\b(eval|new\s+Function)\s*\(", line):
            src = _contains_tainted_var(line, tainted_vars)
            if src:
                add_finding(
                    "CWE-94",
                    "Code Injection via `eval()` / `new Function()`",
                    idx,
                    f"Untrusted data (`{src}`) is evaluated as executable JavaScript.",
                    "Arbitrary code execution in the Node.js server or browser context.",
                    "Replace `eval()`/`new Function()` with `JSON.parse()` or an explicit safe parser.",
                    0.92,
                    source_var=src,
                    sink_call="eval",
                )

        # 4. XSS (CWE-79)
        if re.search(r"(\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)", line):
            src = _contains_tainted_var(line, tainted_vars)
            if src and not re.search(r"DOMPurify\.sanitize|escapeHtml", line):
                add_finding(
                    "CWE-79",
                    "Cross-Site Scripting (XSS) via unsafe DOM sink",
                    idx,
                    f"Untrusted input (`{src}`) is written into an HTML sink without sanitization.",
                    "Injected script markup executes in the user's browser session.",
                    "Use `textContent` instead of `innerHTML`, or sanitize HTML with DOMPurify.",
                    0.88,
                    source_var=src,
                    sink_call="innerHTML/document.write",
                )
        elif re.search(r"res\.send\s*\(", line) and re.search(r"<\s*(div|h[1-6]|p|span|html|body)", line, re.I):
            src = _contains_tainted_var(line, tainted_vars)
            if src and not re.search(r"escapeHtml|DOMPurify", line):
                add_finding(
                    "CWE-79",
                    "Reflected XSS in Express HTML response",
                    idx,
                    f"Untrusted input (`{src}`) is interpolated directly into an HTML `res.send()` response.",
                    "Malicious script markup in user input executes in victims' browsers.",
                    "Return JSON (`res.json`) or escape HTML output before rendering.",
                    0.86,
                    source_var=src,
                    sink_call="res.send",
                )

        # 5. Path Traversal (CWE-22)
        if re.search(r"\bfs\.(readFile|readFileSync|writeFile|writeFileSync|createReadStream)\s*\(", line) and not has_path_guard:
            src = _contains_tainted_var(line, tainted_vars)
            if src:
                add_finding(
                    "CWE-22",
                    "Path Traversal in filesystem access",
                    idx,
                    f"Untrusted path value (`{src}`) reaches Node.js filesystem API without base-directory confinement.",
                    "Traversal sequences (`../`) can expose or overwrite files outside the intended directory.",
                    "Resolve with `path.resolve(baseDir, userPath)` and verify `resolved.startsWith(path.resolve(baseDir) + path.sep)`.",
                    0.86,
                    source_var=src,
                    sink_call="fs.readFile",
                )

        # 6. SSRF (CWE-918)
        if re.search(r"\b(fetch|axios\.(get|post|put|delete|request))\s*\(", line) and not has_ssrf_guard:
            src = _contains_tainted_var(line, tainted_vars)
            if src:
                add_finding(
                    "CWE-918",
                    "Server-Side Request Forgery (SSRF) via outbound HTTP request",
                    idx,
                    f"User-controlled URL (`{src}`) is passed to an outbound HTTP request without host allow-listing.",
                    "Attackers can force the server to request internal network hosts or cloud metadata services.",
                    "Validate the parsed URL scheme and hostname against an explicit allow-list and block private IP ranges.",
                    0.84,
                    source_var=src,
                    sink_call="fetch/axios",
                )

        # 7. Hardcoded secrets (CWE-798)
        for tok_label, pat in JS_SECRET_PATTERNS:
            if pat.search(line):
                add_finding(
                    "CWE-798",
                    f"Hardcoded {tok_label}",
                    idx,
                    f"High-confidence secret literal ({tok_label}) found in source code.",
                    "Anyone reading the bundle or repository can extract and misuse the credential.",
                    "Rotate the secret and load it via `process.env` on the server side.",
                    0.94,
                    sink_call="hardcoded_literal",
                )
        sm = JS_SECRET_VAR_RE.search(line)
        if sm:
            vname, sval = sm.group(1), sm.group(2)
            if not any(p in sval.lower() for p in ("example", "placeholder", "changeme", "your_", "your-", "test", "dummy")):
                add_finding(
                    "CWE-798",
                    f"Hardcoded credential `{vname}`",
                    idx,
                    f"Hardcoded secret value assigned to `{vname}`.",
                    "Exposed credentials in source code or client bundles compromise authentication.",
                    "Move credentials to environment variables (`process.env`) and rotate the exposed value.",
                    0.84,
                    source_var=vname,
                    sink_call="hardcoded_literal",
                )

    ctx = ParsedContext(
        filename=filename,
        language=language,
        line_count=len(raw_lines),
        imports=imports,
        functions=functions,
        classes=[],
    )
    return ctx, findings
