"""
Deterministic AST + Dataflow (Source-to-Sink) Security Analyzer for Python.

Never executes or imports the analyzed source code.
Covers 8 priority CWE categories:
- CWE-89  SQL Injection
- CWE-78  OS Command Injection
- CWE-22  Path Traversal
- CWE-79  Cross-Site Scripting (XSS)
- CWE-502 Unsafe Deserialization
- CWE-918 Server-Side Request Forgery (SSRF)
- CWE-94  Code Injection / Dangerous eval/exec
- CWE-798 Hardcoded Credentials & Secrets
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any

from rag_engine.security import normalize_text
from .models import CWE_CATALOG, Finding, ParsedContext

# High-confidence secret token formats (regex used only on string literals)
SECRET_TOKEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("Bearer / API Secret Token", re.compile(r"\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{20,}\b")),
]

SECRET_VAR_NAME_RE = re.compile(
    r"(password|passwd|pwd|secret_key|api_key|apikey|auth_token|access_token|"
    r"private_key|jwt_secret|db_pass|db_password|client_secret|master_key|signing_key)$",
    re.I,
)

PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change-me",
    "change_me",
    "your-api-key",
    "your_api_key",
    "your-secret-key",
    "your_secret_key",
    "example",
    "example-secret",
    "placeholder",
    "dummy",
    "test",
    "testing",
    "none",
    "null",
    "xxx",
    "xxxx",
    "todo",
    "replace_me",
    "replace-me",
    "fake",
}

SQL_KEYWORD_RE = re.compile(r"\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|UNION\s+SELECT)\b", re.I)
HTML_TAG_RE = re.compile(r"<\s*(html|body|div|span|p|h[1-6]|script|a|img|table|tr|td|ul|li|form|input|iframe)\b", re.I)

WEB_DECORATOR_HINTS = ("route", "get", "post", "put", "delete", "patch", "api_view", "action")

EXTERNAL_SOURCE_CALLS = {
    "input",
    "os.getenv",
    "os.environ.get",
    "request.args.get",
    "request.form.get",
    "request.values.get",
    "request.headers.get",
    "request.cookies.get",
    "request.get_json",
    "request.get_data",
    "flask.request.args.get",
    "flask.request.form.get",
    "flask.request.get_json",
    "sys.stdin.read",
    "sys.stdin.readline",
}

EXTERNAL_SOURCE_ATTRS = {
    "sys.argv",
    "os.environ",
    "request.args",
    "request.form",
    "request.json",
    "request.data",
    "request.values",
    "request.headers",
    "request.cookies",
    "request.GET",
    "request.POST",
    "request.body",
    "request.query_params",
    "flask.request.args",
    "flask.request.form",
    "flask.request.json",
}

HTTP_CLIENT_SINKS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.head",
    "requests.patch",
    "requests.request",
    "urllib.request.urlopen",
    "urlopen",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.delete",
    "httpx.request",
}

SUBPROCESS_SINKS = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.check_call",
}

SQL_EXECUTE_METHODS = {"execute", "executemany", "executescript", "raw"}

FILE_OPEN_SINKS = {"open", "io.open", "codecs.open", "send_file", "flask.send_file"}
PATH_IO_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "open"}
SHUTIL_SINKS = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.remove", "os.unlink"}

PATH_SANITIZER_CALLS = {
    "is_relative_to",
    "commonpath",
    "secure_filename",
    "basename",
}

HTML_SANITIZER_CALLS = {"html.escape", "escape", "markupsafe.escape", "bleach.clean", "cgi.escape"}
SHELL_SANITIZER_CALLS = {"shlex.quote", "pipes.quote"}


@dataclass
class TaintInfo:
    """Tracks where a tainted value originated and which protections apply."""

    origin: str  # "external_input" | "function_param" | "derived"
    source_desc: str
    sanitized_for: set[str]


def _get_dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _resolve_alias(name: str | None, aliases: dict[str, str]) -> str:
    if not name:
        return ""
    parts = name.split(".")
    if parts[0] in aliases:
        parts[0] = aliases[parts[0]]
    return ".".join(parts)


def _extract_snippet(lines: list[str], start: int, end: int) -> str:
    s = max(1, start)
    e = min(len(lines), max(end, s))
    return "\n".join(lines[s - 1 : e]).strip()


def _is_constant_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_constant_expr(node.left) and _is_constant_expr(node.right)
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_is_constant_expr(elt) for elt in node.elts)
    return False


def _looks_like_placeholder(value: str) -> bool:
    stripped = value.strip()
    lowered = stripped.lower()
    if len(stripped) < 6:
        return True
    if lowered in PLACEHOLDER_VALUES:
        return True
    if any(tok in lowered for tok in ("example", "placeholder", "changeme", "change-me", "your_", "your-", "<your")):
        return True
    if stripped.startswith("${") or stripped.startswith("$"):
        return True
    return False


def _contains_sql_literal(node: ast.AST, str_values: dict[str, str]) -> bool:
    """Check whether an expression visibly builds a SQL statement."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(SQL_KEYWORD_RE.search(node.value))
    if isinstance(node, ast.Name) and node.id in str_values:
        return bool(SQL_KEYWORD_RE.search(str_values[node.id]))
    if isinstance(node, ast.JoinedStr):
        joined = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        return bool(SQL_KEYWORD_RE.search(joined))
    if isinstance(node, ast.BinOp):
        return _contains_sql_literal(node.left, str_values) or _contains_sql_literal(node.right, str_values)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _contains_sql_literal(node.func.value, str_values)
    return False


def _contains_html_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(HTML_TAG_RE.search(node.value))
    if isinstance(node, ast.JoinedStr):
        joined = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        return bool(HTML_TAG_RE.search(joined))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _contains_html_literal(node.left) or _contains_html_literal(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _contains_html_literal(node.func.value)
    return False


def _has_dynamic_interpolation(node: ast.AST) -> bool:
    """Return True if expression dynamically combines strings with non-constant values."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not _is_constant_expr(node)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return bool(node.args or node.keywords)
    return False


def _scope_has_path_guard(func_node: ast.AST) -> bool:
    """Check if the enclosing function contains canonical path confinement or allowlist checks."""
    has_resolve = False
    has_startswith_or_relative = False
    for sub in ast.walk(func_node):
        if isinstance(sub, ast.Call):
            dotted = _get_dotted_name(sub.func) or ""
            tail = dotted.split(".")[-1]
            if tail in PATH_SANITIZER_CALLS:
                return True
            if tail in ("resolve", "abspath", "realpath"):
                has_resolve = True
            if tail == "startswith":
                has_startswith_or_relative = True
        if isinstance(sub, ast.Compare):
            # Allow-list check: `if name not in ALLOWED_FILES` / `if name in ALLOWED`
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in sub.ops):
                comp_src = ast.unparse(sub) if hasattr(ast, "unparse") else ""
                if re.search(r"allow|valid|safe|whitelist|permitted", comp_src, re.I):
                    return True
    return has_resolve and has_startswith_or_relative


def _scope_has_ssrf_guard(func_node: ast.AST) -> bool:
    """Check if the enclosing function validates URL scheme/host/IP against SSRF."""
    has_urlparse = False
    has_ip_or_host_check = False
    for sub in ast.walk(func_node):
        if isinstance(sub, ast.Call):
            dotted = _get_dotted_name(sub.func) or ""
            tail = dotted.split(".")[-1]
            if tail in ("urlparse", "urlsplit"):
                has_urlparse = True
            if tail in ("ip_address", "validate_url", "validate_ollama_url", "is_safe_url"):
                return True
        if isinstance(sub, ast.Attribute):
            if sub.attr in ("is_private", "is_loopback", "is_link_local", "hostname", "netloc"):
                has_ip_or_host_check = True
        if isinstance(sub, ast.Compare):
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in sub.ops):
                comp_src = ast.unparse(sub) if hasattr(ast, "unparse") else ""
                if re.search(r"allow|host|domain|scheme", comp_src, re.I):
                    has_ip_or_host_check = True
    return has_urlparse and has_ip_or_host_check


def _is_web_handler(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in func_node.decorator_list:
        dotted = (_get_dotted_name(dec.func) if isinstance(dec, ast.Call) else _get_dotted_name(dec)) or ""
        if any(hint in dotted.lower() for hint in WEB_DECORATOR_HINTS):
            return True
    # Also check if function name strongly suggests a route/endpoint or accepts `request`
    arg_names = [a.arg.lower() for a in func_node.args.args]
    if "request" in arg_names or "req" in arg_names:
        return True
    return False


def _build_finding(
    seq: int,
    file_name: str,
    cwe_id: str,
    title: str,
    line_start: int,
    line_end: int,
    lines: list[str],
    explanation: str,
    attack_scenario: str,
    remediation: str,
    confidence: float,
    severity: str | None = None,
    source_var: str | None = None,
    sink_call: str | None = None,
) -> Finding:
    cwe_name, default_sev = CWE_CATALOG.get(cwe_id, ("Security Vulnerability", "MEDIUM"))
    return Finding(
        finding_id=f"PY-{cwe_id}-{seq:03d}",
        file_name=file_name,
        language="python",
        title=title,
        cwe_id=cwe_id,
        cwe_name=cwe_name,
        severity=severity or default_sev,
        confidence=round(min(max(confidence, 0.1), 0.99), 2),
        line_start=line_start,
        line_end=line_end,
        evidence=_extract_snippet(lines, line_start, line_end),
        explanation=explanation,
        attack_scenario=attack_scenario,
        remediation=remediation,
        verification_status="Evidence-supported" if confidence >= 0.78 else "Potential",
        verification_notes="Detected by deterministic Python AST source-to-sink analyzer.",
        detector="static_ast",
        source_var=source_var,
        sink_call=sink_call,
    )


class _PythonFileAuditor:
    """Runs AST extraction, helper summary analysis, and source-to-sink checks on one Python file."""

    def __init__(
        self,
        filename: str,
        content: str,
        external_helper_sinks: dict[str, list[tuple[int, str, str]]] | None = None,
    ) -> None:
        self.filename = filename
        self.content = normalize_text(content)
        self.lines = self.content.splitlines()
        self.aliases: dict[str, str] = {}
        self.imports: list[str] = []
        self.functions_meta: list[dict[str, Any]] = []
        self.classes_meta: list[str] = []
        self.findings: list[Finding] = []
        self._seq = 1
        # Map func_name -> list of (param_index, cwe_id, sink_call) for 1-hop inter-procedural flow
        self.local_helper_sinks: dict[str, list[tuple[int, str, str]]] = dict(external_helper_sinks or {})
        # Track local helper functions whose return value dynamically constructs SQL text
        self.sql_builder_helpers: set[str] = set()
        # Track variables holding HTTP client instances (requests.Session, httpx.Client, etc.)
        self.http_client_vars: set[str] = set()

    def _next_seq(self) -> int:
        val = self._seq
        self._seq += 1
        return val

    def _collect_imports_and_structure(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.imports.append(alias.name)
                    if alias.asname:
                        self.aliases[alias.asname] = alias.name
                    else:
                        # For `import urllib.request`, only bind top-level `urllib` -> `urllib`
                        top_pkg = alias.name.split(".")[0]
                        self.aliases[top_pkg] = top_pkg
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for alias in node.names:
                    full = f"{mod}.{alias.name}" if mod else alias.name
                    self.imports.append(full)
                    as_name = alias.asname or alias.name
                    self.aliases[as_name] = full
            elif isinstance(node, ast.ClassDef):
                self.classes_meta.append(node.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions_meta.append(
                    {
                        "name": node.name,
                        "line_start": node.lineno,
                        "line_end": getattr(node, "end_lineno", node.lineno),
                        "args": [a.arg for a in node.args.args],
                    }
                )
                # Detect helper functions that return dynamically interpolated SQL strings
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        if _has_dynamic_interpolation(sub.value) and _contains_sql_literal(sub.value, {}):
                            self.sql_builder_helpers.add(node.name)
                            break

    def _eval_taint(
        self,
        node: ast.AST,
        tainted: dict[str, TaintInfo],
    ) -> TaintInfo | None:
        """Evaluate whether an AST expression carries tainted data."""
        if _is_constant_expr(node):
            return None

        if isinstance(node, ast.Name):
            return tainted.get(node.id)

        if isinstance(node, ast.Attribute):
            resolved = _resolve_alias(_get_dotted_name(node), self.aliases)
            if resolved in EXTERNAL_SOURCE_ATTRS or resolved.endswith(
                (".args", ".form", ".json", ".values", ".GET", ".POST", ".query_params", ".headers", ".cookies")
            ):
                return TaintInfo("external_input", resolved, set())
            return self._eval_taint(node.value, tainted)

        if isinstance(node, ast.Subscript):
            val_taint = self._eval_taint(node.value, tainted)
            if val_taint:
                return val_taint
            resolved = _resolve_alias(_get_dotted_name(node.value), self.aliases)
            if resolved in EXTERNAL_SOURCE_ATTRS or resolved.endswith(
                (".args", ".form", ".json", ".GET", ".POST", ".environ", ".argv")
            ):
                return TaintInfo("external_input", f"{resolved}[...]", set())
            return None

        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    t = self._eval_taint(part.value, tainted)
                    if t:
                        return t
            return None

        if isinstance(node, ast.BinOp):
            lt = self._eval_taint(node.left, tainted)
            rt = self._eval_taint(node.right, tainted)
            return lt or rt

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                t = self._eval_taint(elt, tainted)
                if t:
                    return t
            return None

        if isinstance(node, ast.Dict):
            for v in node.values:
                if v is not None:
                    t = self._eval_taint(v, tainted)
                    if t:
                        return t
            return None

        if isinstance(node, ast.IfExp):
            return self._eval_taint(node.body, tainted) or self._eval_taint(node.orelse, tainted)

        if isinstance(node, ast.Call):
            resolved = _resolve_alias(_get_dotted_name(node.func), self.aliases)
            tail = resolved.split(".")[-1] if resolved else ""

            # Type casts to numeric types neutralize string-injection taint
            if resolved in ("int", "float", "bool", "uuid.UUID"):
                return None

            # HTML / shell / path sanitizers
            if resolved in HTML_SANITIZER_CALLS or tail == "escape":
                inner = self._eval_taint(node.args[0], tainted) if node.args else None
                if inner:
                    return TaintInfo(inner.origin, inner.source_desc, inner.sanitized_for | {"CWE-79"})
                return None

            if resolved in SHELL_SANITIZER_CALLS:
                inner = self._eval_taint(node.args[0], tainted) if node.args else None
                if inner:
                    return TaintInfo(inner.origin, inner.source_desc, inner.sanitized_for | {"CWE-78"})
                return None

            if tail in ("secure_filename", "basename"):
                inner = self._eval_taint(node.args[0], tainted) if node.args else None
                if inner:
                    return TaintInfo(inner.origin, inner.source_desc, inner.sanitized_for | {"CWE-22"})
                return None

            # Direct external input calls
            if resolved in EXTERNAL_SOURCE_CALLS or any(
                resolved.endswith(suffix)
                for suffix in (".args.get", ".form.get", ".values.get", ".headers.get", ".cookies.get", ".get_json", ".GET.get", ".POST.get")
            ):
                return TaintInfo("external_input", f"{resolved}()", set())

            # Propagate taint through string/path/helper operations
            if isinstance(node.func, ast.Attribute):
                base_t = self._eval_taint(node.func.value, tainted)
                if base_t:
                    return base_t
            for arg in node.args:
                arg_t = self._eval_taint(arg, tainted)
                if arg_t:
                    return arg_t
            for kw in node.keywords:
                kw_t = self._eval_taint(kw.value, tainted)
                if kw_t:
                    return kw_t
            return None

        return None

    def _check_hardcoded_secret_assign(self, target_name: str, value_node: ast.AST, lineno: int, end_lineno: int) -> None:
        if not isinstance(value_node, ast.Constant) or not isinstance(value_node.value, str):
            return
        val = value_node.value
        for tok_label, pat in SECRET_TOKEN_PATTERNS:
            if pat.search(val):
                self.findings.append(
                    _build_finding(
                        seq=self._next_seq(),
                        file_name=self.filename,
                        cwe_id="CWE-798",
                        title=f"Hardcoded {tok_label} in `{target_name}`",
                        line_start=lineno,
                        line_end=end_lineno,
                        lines=self.lines,
                        explanation=f"A high-confidence credential or private key literal ({tok_label}) is hardcoded in `{target_name}`.",
                        attack_scenario="Anyone with read access to the source repository, build artifacts, or container image can extract this credential and access the backing service.",
                        remediation="Remove the literal secret from source code, rotate the credential immediately, and load it from environment variables (`os.environ`) or a secrets manager.",
                        confidence=0.95,
                        severity="HIGH",
                        source_var=target_name,
                        sink_call="hardcoded_literal",
                    )
                )
                return

        if SECRET_VAR_NAME_RE.search(target_name) and not _looks_like_placeholder(val):
            self.findings.append(
                _build_finding(
                    seq=self._next_seq(),
                    file_name=self.filename,
                    cwe_id="CWE-798",
                    title=f"Hardcoded credential assigned to `{target_name}`",
                    line_start=lineno,
                    line_end=end_lineno,
                    lines=self.lines,
                    explanation=f"Variable `{target_name}` is assigned a non-placeholder literal secret string directly in source code.",
                    attack_scenario="Hardcoded credentials in version control or distributed packages can be extracted to impersonate the application or access protected resources.",
                    remediation="Load credentials at runtime from `os.environ.get(...)` or a dedicated vault/secrets manager rather than committing literals to source code.",
                    confidence=0.86,
                    severity="HIGH",
                    source_var=target_name,
                    sink_call="hardcoded_literal",
                )
            )

    def _scan_raw_secret_tokens(self) -> None:
        """Fallback secret token scanner for syntax-broken files."""
        for idx, line in enumerate(self.lines, 1):
            for tok_label, pat in SECRET_TOKEN_PATTERNS:
                if pat.search(line):
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-798",
                            title=f"Hardcoded {tok_label}",
                            line_start=idx,
                            line_end=idx,
                            lines=self.lines,
                            explanation=f"A hardcoded secret token pattern ({tok_label}) appears directly in source code.",
                            attack_scenario="Exposure of source code or logs reveals the static credential to unauthorized parties.",
                            remediation="Revoke the exposed secret and load credentials exclusively from environment variables or a secrets manager.",
                            confidence=0.92,
                            severity="HIGH",
                        )
                    )

    def _inspect_call(
        self,
        call: ast.Call,
        tainted: dict[str, TaintInfo],
        dynamic_sql_vars: dict[str, TaintInfo],
        str_values: dict[str, str],
        scope_node: ast.AST,
        has_path_guard: bool,
        has_ssrf_guard: bool,
        is_web: bool,
        param_names: list[str],
        scope_func_name: str | None,
    ) -> None:
        resolved = _resolve_alias(_get_dotted_name(call.func), self.aliases)
        tail = resolved.split(".")[-1] if resolved else ""
        lineno = call.lineno
        end_lineno = getattr(call, "end_lineno", lineno)

        def record_helper_sink(taint: TaintInfo, cwe: str, sink: str) -> None:
            if scope_func_name and taint.origin == "function_param":
                if taint.source_desc in param_names:
                    idx = param_names.index(taint.source_desc)
                    self.local_helper_sinks.setdefault(scope_func_name, []).append((idx, cwe, sink))

        # --- 1. SQL Injection (CWE-89) ---
        if tail in SQL_EXECUTE_METHODS and call.args:
            first_arg = call.args[0]
            # Unwrap sqlalchemy text(...) if present
            if isinstance(first_arg, ast.Call) and _resolve_alias(_get_dotted_name(first_arg.func), self.aliases).endswith("text") and first_arg.args:
                first_arg = first_arg.args[0]

            arg_taint: TaintInfo | None = None
            is_dynamic = False
            from_sql_var = False
            if isinstance(first_arg, ast.Name) and first_arg.id in dynamic_sql_vars:
                arg_taint = dynamic_sql_vars[first_arg.id]
                is_dynamic = True
                from_sql_var = True
            elif _has_dynamic_interpolation(first_arg):
                arg_taint = self._eval_taint(first_arg, tainted)
                is_dynamic = True
            elif isinstance(first_arg, ast.Call):
                cname = (_get_dotted_name(first_arg.func) or "").split(".")[-1]
                if cname in self.sql_builder_helpers:
                    arg_taint = self._eval_taint(first_arg, tainted)
                    is_dynamic = True
                    from_sql_var = True

            if is_dynamic and arg_taint is not None and "CWE-89" not in arg_taint.sanitized_for:
                # Confirm it looks like SQL (either proven SQL variable, inline SQL literal, or DB receiver)
                receiver = (_get_dotted_name(call.func.value) if isinstance(call.func, ast.Attribute) else "") or ""
                looks_sql = (
                    from_sql_var
                    or _contains_sql_literal(first_arg, str_values)
                    or bool(re.search(r"cur|cursor|conn|db|sql|session|engine|objects", receiver, re.I))
                )
                if looks_sql:
                    conf = 0.94 if arg_taint.origin == "external_input" or is_web else 0.85
                    record_helper_sink(arg_taint, "CWE-89", resolved)
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-89",
                            title="SQL Injection via dynamic query construction",
                            line_start=lineno,
                            line_end=end_lineno,
                            lines=self.lines,
                            explanation=(
                                f"Untrusted or dynamic value from `{arg_taint.source_desc}` is interpolated directly into a SQL "
                                f"statement passed to `{resolved}()` instead of using bound parameters."
                            ),
                            attack_scenario=(
                                "An attacker supplying SQL metacharacters in the untrusted input can alter the query structure, "
                                "bypass authentication, or read/modify unauthorized database records."
                            ),
                            remediation=(
                                "Use parameterized queries with placeholders (e.g., `cursor.execute('SELECT ... WHERE id = ?', (user_id,))`) "
                                "so database drivers keep query logic strictly separated from data."
                            ),
                            confidence=conf,
                            source_var=arg_taint.source_desc,
                            sink_call=resolved,
                        )
                    )
                    return

        # --- 2. OS Command Injection (CWE-78) ---
        if resolved in ("os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput"):
            if call.args:
                arg_taint = self._eval_taint(call.args[0], tainted)
                if arg_taint and "CWE-78" not in arg_taint.sanitized_for:
                    conf = 0.95 if arg_taint.origin == "external_input" or is_web else 0.86
                    record_helper_sink(arg_taint, "CWE-78", resolved)
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-78",
                            title=f"OS Command Injection via `{resolved}()`",
                            line_start=lineno,
                            line_end=end_lineno,
                            lines=self.lines,
                            explanation=f"Dynamic input from `{arg_taint.source_desc}` reaches shell execution sink `{resolved}()`.",
                            attack_scenario="Shell metacharacters in the untrusted input can chain arbitrary operating system commands under the application's privileges.",
                            remediation="Replace shell invocation with `subprocess.run(['cmd', arg], shell=False, check=True)` using an argument list and validate inputs against a strict allow-list.",
                            confidence=conf,
                            source_var=arg_taint.source_desc,
                            sink_call=resolved,
                        )
                    )
                    return

        if resolved in SUBPROCESS_SINKS:
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in call.keywords
            )
            cmd_arg = call.args[0] if call.args else None
            # Also detect ["sh", "-c", tainted] / ["cmd", "/c", tainted]
            explicit_shell_list = False
            if isinstance(cmd_arg, (ast.List, ast.Tuple)) and len(cmd_arg.elts) >= 3:
                first_elt = cmd_arg.elts[0]
                second_elt = cmd_arg.elts[1]
                if (
                    isinstance(first_elt, ast.Constant)
                    and str(first_elt.value).lower() in ("sh", "/bin/sh", "bash", "/bin/bash", "cmd", "cmd.exe", "powershell")
                    and isinstance(second_elt, ast.Constant)
                    and str(second_elt.value).lower() in ("-c", "/c", "-command")
                ):
                    explicit_shell_list = True

            if (shell_true or explicit_shell_list) and cmd_arg is not None:
                arg_taint = self._eval_taint(cmd_arg, tainted)
                if arg_taint and "CWE-78" not in arg_taint.sanitized_for:
                    conf = 0.94 if arg_taint.origin == "external_input" or is_web else 0.86
                    record_helper_sink(arg_taint, "CWE-78", resolved)
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-78",
                            title=f"OS Command Injection via `{resolved}(..., shell=True)`",
                            line_start=lineno,
                            line_end=end_lineno,
                            lines=self.lines,
                            explanation=(
                                f"Untrusted input from `{arg_taint.source_desc}` flows into `{resolved}()` with shell interpretation enabled."
                            ),
                            attack_scenario="An attacker can inject shell operators into the input to execute unintended OS commands.",
                            remediation="Pass commands as a list of arguments with `shell=False` and validate user-supplied parameters against an allow-list.",
                            confidence=conf,
                            source_var=arg_taint.source_desc,
                            sink_call=resolved,
                        )
                    )
                    return

        # --- 3. Code Injection / Dangerous eval/exec (CWE-94) ---
        if resolved in ("eval", "exec", "compile") and call.args:
            arg_taint = self._eval_taint(call.args[0], tainted)
            if arg_taint is not None or not _is_constant_expr(call.args[0]):
                src_desc = arg_taint.source_desc if arg_taint else "dynamic expression"
                conf = 0.95 if (arg_taint and (arg_taint.origin == "external_input" or is_web)) else 0.85
                if arg_taint:
                    record_helper_sink(arg_taint, "CWE-94", resolved)
                self.findings.append(
                    _build_finding(
                        seq=self._next_seq(),
                        file_name=self.filename,
                        cwe_id="CWE-94",
                        title=f"Code Injection via dangerous `{resolved}()`",
                        line_start=lineno,
                        line_end=end_lineno,
                        lines=self.lines,
                        explanation=f"Dynamic or untrusted data (`{src_desc}`) is evaluated as executable Python code via `{resolved}()`.",
                        attack_scenario="Supplying crafted Python expressions to `eval`/`exec` leads to arbitrary code execution within the Python runtime.",
                        remediation="Avoid `eval()`/`exec()` on untrusted input. Use `ast.literal_eval()` for literal data parsing or explicit dispatch tables for operations.",
                        confidence=conf,
                        source_var=src_desc,
                        sink_call=resolved,
                    )
                )
                return

        # --- 4. Unsafe Deserialization (CWE-502) ---
        if resolved in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads", "shelve.open"):
            arg_taint = self._eval_taint(call.args[0], tainted) if call.args else None
            # Even without explicit taint, deserializing non-constant input with pickle is dangerous
            if arg_taint is not None or (call.args and not _is_constant_expr(call.args[0])):
                src_desc = arg_taint.source_desc if arg_taint else "external serialized stream"
                conf = 0.92 if arg_taint else 0.82
                if arg_taint:
                    record_helper_sink(arg_taint, "CWE-502", resolved)
                self.findings.append(
                    _build_finding(
                        seq=self._next_seq(),
                        file_name=self.filename,
                        cwe_id="CWE-502",
                        title=f"Unsafe Deserialization via `{resolved}()`",
                        line_start=lineno,
                        line_end=end_lineno,
                        lines=self.lines,
                        explanation=f"`{resolved}()` deserializes data from `{src_desc}`, which can execute arbitrary object constructors during unpickling.",
                        attack_scenario="A crafted serialized payload can trigger arbitrary code execution when processed by `pickle.load(s)`.",
                        remediation="Use safe data-only formats such as `json.loads()` with schema validation instead of `pickle`/`marshal`.",
                        confidence=conf,
                        source_var=src_desc,
                        sink_call=resolved,
                    )
                )
                return

        if resolved == "yaml.load":
            loader_kw = next((kw.value for kw in call.keywords if kw.arg == "Loader"), None)
            loader_name = _resolve_alias(_get_dotted_name(loader_kw), self.aliases) if loader_kw else ""
            if loader_name not in ("yaml.SafeLoader", "yaml.CSafeLoader", "SafeLoader", "CSafeLoader"):
                arg_taint = self._eval_taint(call.args[0], tainted) if call.args else None
                src_desc = arg_taint.source_desc if arg_taint else "YAML input"
                self.findings.append(
                    _build_finding(
                        seq=self._next_seq(),
                        file_name=self.filename,
                        cwe_id="CWE-502",
                        title="Unsafe YAML Deserialization via `yaml.load()` without SafeLoader",
                        line_start=lineno,
                        line_end=end_lineno,
                        lines=self.lines,
                        explanation=f"`yaml.load()` is invoked without `SafeLoader` on `{src_desc}`, permitting arbitrary Python object instantiation.",
                        attack_scenario="Malicious YAML tags in untrusted input can instantiate arbitrary Python objects and execute code.",
                        remediation="Use `yaml.safe_load(data)` (or `yaml.load(data, Loader=yaml.SafeLoader)`).",
                        confidence=0.90,
                        source_var=src_desc,
                        sink_call="yaml.load",
                    )
                )
                return

        # --- 5. Path Traversal (CWE-22) ---
        is_file_sink = resolved in FILE_OPEN_SINKS or resolved in SHUTIL_SINKS or (
            isinstance(call.func, ast.Attribute) and call.func.attr in PATH_IO_METHODS
        )
        if is_file_sink and not has_path_guard:
            target_expr = (
                call.func.value
                if (isinstance(call.func, ast.Attribute) and call.func.attr in PATH_IO_METHODS)
                else (call.args[0] if call.args else None)
            )
            if target_expr is not None:
                arg_taint = self._eval_taint(target_expr, tainted)
                if arg_taint and "CWE-22" not in arg_taint.sanitized_for:
                    conf = 0.90 if arg_taint.origin == "external_input" or is_web else 0.80
                    record_helper_sink(arg_taint, "CWE-22", resolved)
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-22",
                            title=f"Path Traversal in file operation `{resolved}()`",
                            line_start=lineno,
                            line_end=end_lineno,
                            lines=self.lines,
                            explanation=(
                                f"Untrusted path input from `{arg_taint.source_desc}` reaches filesystem sink `{resolved}()` "
                                "without canonical base-directory confinement."
                            ),
                            attack_scenario="Directory traversal sequences (e.g., `../`) in the filename can escape the intended directory and access or overwrite sensitive files.",
                            remediation="Canonicalize paths using `Path(base_dir).resolve()` and verify `target.resolve().is_relative_to(base.resolve())` (and optionally enforce filename allow-lists).",
                            confidence=conf,
                            source_var=arg_taint.source_desc,
                            sink_call=resolved,
                        )
                    )
                    return

        # --- 6. SSRF (CWE-918) ---
        receiver_name = (_get_dotted_name(call.func.value) if isinstance(call.func, ast.Attribute) else "") or ""
        is_http_sink = resolved in HTTP_CLIENT_SINKS or (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in ("get", "post", "put", "delete", "head", "patch", "request")
            and (
                receiver_name in self.http_client_vars
                or bool(re.search(r"http|session|client|requests", receiver_name, re.I))
            )
        )
        if is_http_sink and not has_ssrf_guard:
            url_arg = call.args[0] if call.args else next((kw.value for kw in call.keywords if kw.arg == "url"), None)
            if url_arg is not None:
                arg_taint = self._eval_taint(url_arg, tainted)
                if arg_taint and "CWE-918" not in arg_taint.sanitized_for:
                    conf = 0.90 if arg_taint.origin == "external_input" or is_web else 0.80
                    record_helper_sink(arg_taint, "CWE-918", resolved)
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-918",
                            title=f"Server-Side Request Forgery (SSRF) via `{resolved}()`",
                            line_start=lineno,
                            line_end=end_lineno,
                            lines=self.lines,
                            explanation=f"User-controlled URL data from `{arg_taint.source_desc}` is passed directly to outbound HTTP request `{resolved}()` without host/IP validation.",
                            attack_scenario="An attacker can direct the server to query internal services, loopback ports, or cloud metadata endpoints (`169.254.169.254`).",
                            remediation="Parse the URL with `urllib.parse.urlparse`, restrict scheme to `https`, validate hostnames against a strict allow-list, and block private/loopback/link-local IP ranges.",
                            confidence=conf,
                            source_var=arg_taint.source_desc,
                            sink_call=resolved,
                        )
                    )
                    return

        # --- 7. Cross-Site Scripting / SSTI (CWE-79) ---
        if resolved in ("render_template_string", "flask.render_template_string", "Markup", "markupsafe.Markup", "mark_safe", "django.utils.safestring.mark_safe"):
            if call.args:
                arg_taint = self._eval_taint(call.args[0], tainted)
                if arg_taint and "CWE-79" not in arg_taint.sanitized_for:
                    conf = 0.92 if arg_taint.origin == "external_input" or is_web else 0.84
                    record_helper_sink(arg_taint, "CWE-79", resolved)
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-79",
                            title=f"Cross-Site Scripting / Unsafe HTML Rendering via `{resolved}()`",
                            line_start=lineno,
                            line_end=end_lineno,
                            lines=self.lines,
                            explanation=f"Untrusted input from `{arg_taint.source_desc}` is passed into `{resolved}()` bypassing automatic HTML escaping.",
                            attack_scenario="Injected HTML or JavaScript payloads are rendered unescaped in the victim's browser, enabling session theft or DOM manipulation (and SSTI if `render_template_string` is used).",
                            remediation="Use auto-escaped template files (`render_template('page.html', data=value)`) or explicitly escape untrusted values with `html.escape()` / `markupsafe.escape()`.",
                            confidence=conf,
                            source_var=arg_taint.source_desc,
                            sink_call=resolved,
                        )
                    )
                    return

        if tail in ("make_response", "Response", "HTMLResponse", "HttpResponse") and call.args:
            first_html = call.args[0]
            if _has_dynamic_interpolation(first_html) and _contains_html_literal(first_html):
                arg_taint = self._eval_taint(first_html, tainted)
                if arg_taint and "CWE-79" not in arg_taint.sanitized_for:
                    self.findings.append(
                        _build_finding(
                            seq=self._next_seq(),
                            file_name=self.filename,
                            cwe_id="CWE-79",
                            title=f"Reflected XSS in HTML response via `{resolved}()`",
                            line_start=lineno,
                            line_end=end_lineno,
                            lines=self.lines,
                            explanation=f"Untrusted input from `{arg_taint.source_desc}` is interpolated into raw HTML passed to `{resolved}()` without escaping.",
                            attack_scenario="Injected HTML or JavaScript markup executes in users' browsers.",
                            remediation="Escape untrusted content using `html.escape()` / `markupsafe.escape()` or render via an auto-escaping template.",
                            confidence=0.89,
                            source_var=arg_taint.source_desc,
                            sink_call=resolved,
                        )
                    )
                    return

        # --- 8. Inter-procedural 1-hop helper sink propagation ---
        callee_short = tail
        if callee_short in self.local_helper_sinks and call.args:
            for param_idx, cwe_id, inner_sink in self.local_helper_sinks[callee_short]:
                if param_idx < len(call.args):
                    arg_taint = self._eval_taint(call.args[param_idx], tainted)
                    if arg_taint and arg_taint.origin == "external_input" and cwe_id not in arg_taint.sanitized_for:
                        self.findings.append(
                            _build_finding(
                                seq=self._next_seq(),
                                file_name=self.filename,
                                cwe_id=cwe_id,
                                title=f"Cross-function {CWE_CATALOG.get(cwe_id, ('Vulnerability',))[0]} via helper `{callee_short}()`",
                                line_start=lineno,
                                line_end=end_lineno,
                                lines=self.lines,
                                explanation=(
                                    f"External input `{arg_taint.source_desc}` is passed to helper `{callee_short}()`, "
                                    f"which reaches dangerous sink `{inner_sink}()` without neutralizing sanitization."
                                ),
                                attack_scenario="Untrusted input propagates across the helper boundary into the underlying dangerous operation.",
                                remediation="Validate or sanitize input before calling the helper and harden the underlying sink inside the helper function.",
                                confidence=0.84,
                                source_var=arg_taint.source_desc,
                                sink_call=f"{callee_short}->{inner_sink}",
                            )
                        )

    def _analyze_block(
        self,
        stmts: list[ast.stmt],
        tainted: dict[str, TaintInfo],
        dynamic_sql_vars: dict[str, TaintInfo],
        str_values: dict[str, str],
        scope_node: ast.AST,
        has_path_guard: bool,
        has_ssrf_guard: bool,
        is_web: bool,
        param_names: list[str],
        scope_func_name: str | None,
    ) -> None:
        for stmt in stmts:
            # Handle nested function definitions with their own child scope (inheriting closure taint)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(stmt, outer_taint=dict(tainted))
                continue
            if isinstance(stmt, ast.ClassDef):
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._analyze_function(item, outer_taint=dict(tainted))
                    elif isinstance(item, ast.Assign):
                        for tgt in item.targets:
                            if isinstance(tgt, ast.Name):
                                self._check_hardcoded_secret_assign(tgt.id, item.value, item.lineno, getattr(item, "end_lineno", item.lineno))
                continue

            # Track assignments & secrets
            if isinstance(stmt, ast.Assign):
                val_taint = self._eval_taint(stmt.value, tainted)
                is_dyn_sql = _has_dynamic_interpolation(stmt.value) and _contains_sql_literal(stmt.value, str_values)
                if not is_dyn_sql and isinstance(stmt.value, ast.Call):
                    called_name = (_get_dotted_name(stmt.value.func) or "").split(".")[-1]
                    if called_name in self.sql_builder_helpers:
                        is_dyn_sql = True
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        self._check_hardcoded_secret_assign(tgt.id, stmt.value, stmt.lineno, getattr(stmt, "end_lineno", stmt.lineno))
                        if isinstance(stmt.value, ast.Call):
                            ctor = _resolve_alias(_get_dotted_name(stmt.value.func), self.aliases)
                            if ctor in ("requests.Session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession"):
                                self.http_client_vars.add(tgt.id)
                        if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                            str_values[tgt.id] = stmt.value.value
                        if val_taint is not None:
                            tainted[tgt.id] = val_taint
                            if is_dyn_sql:
                                dynamic_sql_vars[tgt.id] = val_taint
                        else:
                            tainted.pop(tgt.id, None)
                            dynamic_sql_vars.pop(tgt.id, None)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                self._check_hardcoded_secret_assign(stmt.target.id, stmt.value, stmt.lineno, getattr(stmt, "end_lineno", stmt.lineno))
                val_taint = self._eval_taint(stmt.value, tainted)
                if val_taint is not None:
                    tainted[stmt.target.id] = val_taint
                else:
                    tainted.pop(stmt.target.id, None)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                val_taint = self._eval_taint(stmt.value, tainted)
                if val_taint is not None:
                    tainted[stmt.target.id] = val_taint
                    if _contains_sql_literal(stmt.target, str_values) or _contains_sql_literal(stmt.value, str_values):
                        dynamic_sql_vars[stmt.target.id] = val_taint

            # Check Dict literals for hardcoded secret keys
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Dict):
                    for k, v in zip(sub.keys, sub.values):
                        if isinstance(k, ast.Constant) and isinstance(k.value, str) and v is not None:
                            self._check_hardcoded_secret_assign(k.value, v, getattr(v, "lineno", stmt.lineno), getattr(v, "end_lineno", stmt.lineno))

            # Check Return statements for reflected HTML XSS in web handlers
            if isinstance(stmt, ast.Return) and stmt.value is not None and is_web:
                if _has_dynamic_interpolation(stmt.value) and _contains_html_literal(stmt.value):
                    ret_taint = self._eval_taint(stmt.value, tainted)
                    if ret_taint and "CWE-79" not in ret_taint.sanitized_for:
                        self.findings.append(
                            _build_finding(
                                seq=self._next_seq(),
                                file_name=self.filename,
                                cwe_id="CWE-79",
                                title="Reflected Cross-Site Scripting (XSS) in raw HTML response",
                                line_start=stmt.lineno,
                                line_end=getattr(stmt, "end_lineno", stmt.lineno),
                                lines=self.lines,
                                explanation=f"Untrusted input from `{ret_taint.source_desc}` is interpolated directly into an HTML response without escaping.",
                                attack_scenario="An attacker supplying HTML/script markup can execute arbitrary JavaScript in users' browsers.",
                                remediation="Escape untrusted text with `html.escape()` / `markupsafe.escape()` or render through an auto-escaping template engine.",
                                confidence=0.89,
                                source_var=ret_taint.source_desc,
                                sink_call="html_return",
                            )
                        )

            # Propagate loop target taint for `for x in tainted_iter:` and comprehensions
            stmt_tainted = dict(tainted)
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                iter_taint = self._eval_taint(stmt.iter, tainted)
                if iter_taint and isinstance(stmt.target, ast.Name):
                    tainted[stmt.target.id] = iter_taint
                    stmt_tainted[stmt.target.id] = iter_taint
            for comp_node in ast.walk(stmt):
                if isinstance(comp_node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                    for gen in comp_node.generators:
                        iter_taint = self._eval_taint(gen.iter, stmt_tainted)
                        if iter_taint and isinstance(gen.target, ast.Name):
                            stmt_tainted[gen.target.id] = iter_taint

            # Inspect all direct Call nodes within this statement (without descending into nested defs)
            for node in self._iter_expr_calls(stmt):
                self._inspect_call(
                    call=node,
                    tainted=stmt_tainted,
                    dynamic_sql_vars=dynamic_sql_vars,
                    str_values=str_values,
                    scope_node=scope_node,
                    has_path_guard=has_path_guard,
                    has_ssrf_guard=has_ssrf_guard,
                    is_web=is_web,
                    param_names=param_names,
                    scope_func_name=scope_func_name,
                )

            # Recurse into control-flow sub-blocks
            for branch_attr in ("body", "orelse", "finalbody"):
                branch = getattr(stmt, branch_attr, None)
                if isinstance(branch, list):
                    self._analyze_block(
                        stmts=branch,
                        tainted=dict(tainted),
                        dynamic_sql_vars=dict(dynamic_sql_vars),
                        str_values=dict(str_values),
                        scope_node=scope_node,
                        has_path_guard=has_path_guard,
                        has_ssrf_guard=has_ssrf_guard,
                        is_web=is_web,
                        param_names=param_names,
                        scope_func_name=scope_func_name,
                    )
            if isinstance(stmt, ast.Try):
                for handler in stmt.handlers:
                    self._analyze_block(
                        stmts=handler.body,
                        tainted=dict(tainted),
                        dynamic_sql_vars=dict(dynamic_sql_vars),
                        str_values=dict(str_values),
                        scope_node=scope_node,
                        has_path_guard=has_path_guard,
                        has_ssrf_guard=has_ssrf_guard,
                        is_web=is_web,
                        param_names=param_names,
                        scope_func_name=scope_func_name,
                    )

    @staticmethod
    def _iter_expr_calls(stmt: ast.stmt) -> list[ast.Call]:
        """Collect ast.Call nodes belonging to stmt expressions, excluding nested blocks/defs."""
        calls: list[ast.Call] = []

        def visit(node: ast.AST) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                return
            if isinstance(node, ast.Call):
                calls.append(node)
            for field_name, child in ast.iter_fields(node):
                if node is stmt and field_name in ("body", "orelse", "finalbody", "handlers"):
                    continue
                if isinstance(child, list):
                    for item in child:
                        if isinstance(item, ast.AST):
                            visit(item)
                elif isinstance(child, ast.AST):
                    visit(child)

        visit(stmt)
        return calls

    def _analyze_function(
        self,
        func_node: ast.FunctionDef | ast.AsyncFunctionDef,
        outer_taint: dict[str, TaintInfo],
    ) -> None:
        tainted = dict(outer_taint)
        param_names: list[str] = []
        is_web = _is_web_handler(func_node)

        for arg in func_node.args.args + func_node.args.kwonlyargs:
            if arg.arg in ("self", "cls"):
                continue
            param_names.append(arg.arg)
            origin = "external_input" if is_web else "function_param"
            tainted[arg.arg] = TaintInfo(origin, arg.arg, set())

        # Inspect default argument values for hardcoded secrets (CWE-798)
        pos_defaults = func_node.args.defaults or []
        if pos_defaults:
            for arg, default_node in zip(func_node.args.args[-len(pos_defaults) :], pos_defaults):
                self._check_hardcoded_secret_assign(
                    arg.arg,
                    default_node,
                    getattr(default_node, "lineno", func_node.lineno),
                    getattr(default_node, "end_lineno", func_node.lineno),
                )
        for arg, default_node in zip(func_node.args.kwonlyargs, func_node.args.kw_defaults or []):
            if default_node is not None:
                self._check_hardcoded_secret_assign(
                    arg.arg,
                    default_node,
                    getattr(default_node, "lineno", func_node.lineno),
                    getattr(default_node, "end_lineno", func_node.lineno),
                )

        has_path_guard = _scope_has_path_guard(func_node)
        has_ssrf_guard = _scope_has_ssrf_guard(func_node)

        self._analyze_block(
            stmts=func_node.body,
            tainted=tainted,
            dynamic_sql_vars={},
            str_values={},
            scope_node=func_node,
            has_path_guard=has_path_guard,
            has_ssrf_guard=has_ssrf_guard,
            is_web=is_web,
            param_names=param_names,
            scope_func_name=func_node.name,
        )

    def run(self) -> tuple[ParsedContext, list[Finding]]:
        try:
            tree = ast.parse(self.content, filename=self.filename)
        except SyntaxError as exc:
            self._scan_raw_secret_tokens()
            ctx = ParsedContext(
                filename=self.filename,
                language="python",
                line_count=len(self.lines),
                syntax_error=f"SyntaxError at line {exc.lineno}: {exc.msg}",
            )
            return ctx, self.findings

        self._collect_imports_and_structure(tree)

        # Pass 1: analyze module-level & functions (builds helper sink summaries)
        module_taint: dict[str, TaintInfo] = {}
        has_path_guard = _scope_has_path_guard(tree)
        has_ssrf_guard = _scope_has_ssrf_guard(tree)

        # Analyze functions first so helper_sinks are populated for callers
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(stmt, outer_taint=module_taint)
            elif isinstance(stmt, ast.ClassDef):
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._analyze_function(item, outer_taint=module_taint)

        # Top-level module statements (non-function statements)
        top_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self._analyze_block(
            stmts=top_stmts,
            tainted=module_taint,
            dynamic_sql_vars={},
            str_values={},
            scope_node=tree,
            has_path_guard=has_path_guard,
            has_ssrf_guard=has_ssrf_guard,
            is_web=False,
            param_names=[],
            scope_func_name=None,
        )

        ctx = ParsedContext(
            filename=self.filename,
            language="python",
            line_count=len(self.lines),
            imports=sorted(set(self.imports)),
            functions=self.functions_meta,
            classes=sorted(set(self.classes_meta)),
        )
        return ctx, self.findings


def analyze_python_source(
    filename: str,
    content: str,
    external_helper_sinks: dict[str, list[tuple[int, str, str]]] | None = None,
) -> tuple[ParsedContext, list[Finding], dict[str, list[tuple[int, str, str]]]]:
    """Public entry point for deterministic Python AST security analysis."""
    auditor = _PythonFileAuditor(filename=filename, content=content, external_helper_sinks=external_helper_sinks)
    ctx, findings = auditor.run()
    return ctx, findings, auditor.local_helper_sinks
