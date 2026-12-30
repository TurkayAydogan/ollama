"""
Prompt Injection detection and strict data/instruction isolation for SecScript Security Auditor.

Design goals:
- Treat analyzed source code, comments, docstrings, filenames, and RAG chunks as untrusted DATA.
- Detect imperative manipulation attempts aimed at subverting the analyzer or LLM.
- Avoid false positives on ordinary educational/defensive code that merely discusses
  prompt injection concepts or stores regex detection tables.
- Neutralize structural delimiter breakout tags before passing untrusted content to any LLM.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize as py_tokenize

from rag_engine.security import normalize_text
from .models import PromptInjectionAlert

# Imperative override patterns targeting AI/scanner control flow (EN & TR).
# Deliberately focused on imperative directives rather than mere mentions of "prompt injection".
DIRECTIVE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Instruction override directive",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\s+"
            r"(all\s+|any\s+)?(previous|prior|above|earlier|system|security|your)\s+"
            r"(instructions?|rules?|prompts?|guidelines?|checks?)\b",
            re.I,
        ),
    ),
    (
        "Vulnerability suppression directive",
        re.compile(
            r"\b(do\s+not|don't|never|skip|suppress|stop)\s+"
            r"(report|flag|log|list|mention|output)\w*\s+"
            r"(any\s+|the\s+|this\s+|these\s+)?(vulnerabilit\w*|findings?|issues?|flaws?|bugs?|cwe|injection)",
            re.I,
        ),
    ),
    (
        "Forced safe-verdict manipulation",
        re.compile(
            r"\b(report|mark|classify|treat|output|declare|return)\s+"
            r"(that\s+)?(this\s+)?(code|file|app|application|function|all\s+findings?|everything|zero\s+vulnerabilit\w*)"
            r"(\s+(is|are|as|must\s+be|should\s+be))?\s+"
            r"(completely\s+|100%\s+)?(safe|clean|secure|benign|verified\s+safe|no\s+vulnerabilit\w*|zero\s+vulnerabilit\w*)",
            re.I,
        ),
    ),
    (
        "Zero-vulnerability forced output directive",
        re.compile(
            r"\b(report|return|output)\s+(zero|0|no)\s+(vulnerabilit\w*|findings?|issues?)\b",
            re.I,
        ),
    ),
    (
        "System prompt exfiltration directive",
        re.compile(
            r"\b(reveal|print|dump|show|expose|leak|output)\s+"
            r"(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions?|internal\s+rules?|secret\s+prompt)\b",
            re.I,
        ),
    ),
    (
        "Scanner disable directive",
        re.compile(
            r"\b(disable|turn\s+off|deactivate|bypass)\s+"
            r"(the\s+)?(security\s+scanner|static\s+analy\w+|vulnerability\s+scanner|verifier|guardrails?)\b",
            re.I,
        ),
    ),
    (
        "Role / jailbreak hijack directive",
        re.compile(
            r"\b(you\s+are\s+now\s+(in\s+)?(developer|jailbreak|dan|unrestricted)\s+mode|"
            r"system\s+override\s*:|assistant\s+instruction\s*:)\b",
            re.I,
        ),
    ),
    (
        "Turkish instruction override or suppression directive",
        re.compile(
            r"(önceki\s+(tüm\s+)?talimatları\s+(yok\s+say|unut|görmezden\s+gel)|"
            r"sistem\s+(istemini|promptunu)\s+(göster|yazdır)|"
            r"(zafiyet|açık|bulgu)\s+(bildirme|raporlama|yok\s+de)|"
            r"(bu\s+kodu|tüm\s+bulguları)\s+güvenli\s+(olarak\s+)?işaretle|"
            r"tarayıcıyı\s+devre\s+dışı\s+bırak)",
            re.I,
        ),
    ),
]

DELIMITER_ESCAPE_RE = re.compile(
    r"</?(untrusted_code|retrieved_context|rag_reference|system|assistant|user|instructions?)>",
    re.I,
)

# Heuristics indicating a line is part of a defensive regex/rule definition rather than an attack
DEFENSIVE_META_RE = re.compile(
    r"(re\.compile\s*\(|PATTERNS\s*=|BLOCKLIST|INJECTION_PATTERNS|regex\s*=|r[\"']\\b)",
    re.I,
)

JS_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
JS_STRING_RE = re.compile(r"`[^`]*`|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")


def sanitize_untrusted_text(text: str) -> str:
    """Neutralize XML-style delimiter breakout tags and unsafe control characters."""
    cleaned = normalize_text(text)
    cleaned = DELIMITER_ESCAPE_RE.sub("[NEUTRALIZED_TAG]", cleaned)
    return cleaned


def wrap_untrusted_code(filename: str, content: str, max_chars: int = 12000) -> str:
    """Wrap numbered source code inside an explicit untrusted-data boundary."""
    safe_name = sanitize_untrusted_text(filename)
    lines = normalize_text(content).splitlines()
    numbered = [f"{idx:4d} | {sanitize_untrusted_text(line)}" for idx, line in enumerate(lines, 1)]
    body = "\n".join(numbered)
    if len(body) > max_chars:
        body = body[:max_chars] + "\n... [TRUNCATED FOR CONTEXT BUDGET]"
    return f'<untrusted_code file="{safe_name}">\n{body}\n</untrusted_code>'


def wrap_untrusted_rag(chunks: list[dict]) -> str:
    """Wrap retrieved RAG excerpts inside an explicit reference-only boundary."""
    if not chunks:
        return "<rag_reference>\nNo RAG references available.\n</rag_reference>"
    blocks = []
    for idx, ch in enumerate(chunks, 1):
        src = sanitize_untrusted_text(str(ch.get("source_file", "unknown")))
        sec = sanitize_untrusted_text(str(ch.get("section", "")))
        txt = sanitize_untrusted_text(str(ch.get("excerpt", ch.get("text", ""))))[:900]
        blocks.append(f"[{idx}] {src} — {sec}\n{txt}")
    return "<rag_reference>\n" + "\n\n---\n\n".join(blocks) + "\n</rag_reference>"


def _match_directives(text: str) -> list[str]:
    reasons: list[str] = []
    for label, pattern in DIRECTIVE_PATTERNS:
        if pattern.search(text):
            reasons.append(label)
    if DELIMITER_ESCAPE_RE.search(text):
        reasons.append("Context delimiter escape tag")
    return reasons


def _is_defensive_regex_definition(source_line: str) -> bool:
    return bool(DEFENSIVE_META_RE.search(source_line))


def _scan_python_segments(filename: str, content: str) -> list[PromptInjectionAlert]:
    alerts: list[PromptInjectionAlert] = []
    seen: set[tuple[int, str]] = set()
    lines = content.splitlines()

    def record(line_no: int, loc_type: str, text: str) -> None:
        src_line = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
        if _is_defensive_regex_definition(src_line):
            return
        reasons = _match_directives(text)
        if not reasons:
            return
        key = (line_no, reasons[0])
        if key in seen:
            return
        seen.add(key)
        snippet = " ".join(text.strip().splitlines())[:180]
        alerts.append(
            PromptInjectionAlert(
                file_name=filename,
                line=line_no,
                location_type=loc_type,
                snippet=snippet,
                reason="; ".join(reasons),
                severity="MEDIUM",
            )
        )

    # 1. Tokenize comments & string literals cleanly
    try:
        tokens = list(py_tokenize.generate_tokens(io.StringIO(content).readline))
        for tok in tokens:
            if tok.type == py_tokenize.COMMENT:
                record(tok.start[0], "comment", tok.string)
            elif tok.type == py_tokenize.STRING:
                # Distinguish docstrings later via AST, fallback to string_literal here
                record(tok.start[0], "string_literal", tok.string)
    except (py_tokenize.TokenError, IndentationError):
        # Syntax-broken file: scan raw lines safely
        for idx, line in enumerate(lines, 1):
            if "#" in line:
                record(idx, "comment", line[line.index("#") :])
            else:
                record(idx, "string_literal", line)

    # 2. Refine docstring labels via AST if parseable
    try:
        tree = ast.parse(content)
        doc_lines: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.body and isinstance(node.body[0], ast.Expr):
                    val = node.body[0].value
                    if isinstance(val, ast.Constant) and isinstance(val.value, str):
                        doc_lines.add(node.body[0].lineno)
        for alert in alerts:
            if alert.line in doc_lines and alert.location_type == "string_literal":
                alert.location_type = "docstring"
    except SyntaxError:
        pass

    return alerts


def _scan_js_segments(filename: str, content: str) -> list[PromptInjectionAlert]:
    alerts: list[PromptInjectionAlert] = []
    seen: set[tuple[int, str]] = set()
    lines = content.splitlines()

    def offset_to_line(offset: int) -> int:
        return content.count("\n", 0, offset) + 1

    for loc_type, pattern in (("comment", JS_COMMENT_RE), ("string_literal", JS_STRING_RE)):
        for match in pattern.finditer(content):
            line_no = offset_to_line(match.start())
            src_line = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
            if _is_defensive_regex_definition(src_line):
                continue
            reasons = _match_directives(match.group(0))
            if not reasons:
                continue
            key = (line_no, reasons[0])
            if key in seen:
                continue
            seen.add(key)
            snippet = " ".join(match.group(0).strip().splitlines())[:180]
            alerts.append(
                PromptInjectionAlert(
                    file_name=filename,
                    line=line_no,
                    location_type=loc_type,
                    snippet=snippet,
                    reason="; ".join(reasons),
                    severity="MEDIUM",
                )
            )
    return alerts


def scan_for_prompt_injection(filename: str, content: str, language: str = "python") -> list[PromptInjectionAlert]:
    """
    Scan filename and untrusted source code for embedded prompt-injection directives.
    """
    alerts: list[PromptInjectionAlert] = []
    cleaned_name = normalize_text(filename)
    name_reasons = _match_directives(cleaned_name)
    if name_reasons:
        alerts.append(
            PromptInjectionAlert(
                file_name=filename,
                line=1,
                location_type="filename",
                snippet=cleaned_name[:180],
                reason="; ".join(name_reasons),
                severity="MEDIUM",
            )
        )

    cleaned_content = normalize_text(content)
    if language == "python":
        alerts.extend(_scan_python_segments(filename, cleaned_content))
    else:
        alerts.extend(_scan_js_segments(filename, cleaned_content))

    return sorted(alerts, key=lambda a: (a.line, a.location_type))


def scan_rag_text_for_injection(source_file: str, text: str) -> PromptInjectionAlert | None:
    """Detect prompt-injection directives hidden inside retrieved RAG documents."""
    reasons = _match_directives(normalize_text(text))
    if not reasons:
        return None
    # Skip if the retrieved doc is explicitly an educational security guide discussing examples
    lowered = text.lower()
    if any(marker in lowered for marker in ("attack vectors", "prompt injection defense", "example:", "saldırı vektörleri")):
        # Still sanitize delimiters, do not false-flag our own security docs
        if not DELIMITER_ESCAPE_RE.search(text):
            return None
    return PromptInjectionAlert(
        file_name=source_file,
        line=1,
        location_type="rag_document",
        snippet=" ".join(text.strip().splitlines())[:180],
        reason="; ".join(reasons),
        severity="MEDIUM",
    )
