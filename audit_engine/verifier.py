"""
Independent Verification Agent for SecScript Security Auditor.

Never treats an LLM guess as proof by itself.
For every candidate finding (static or LLM-generated):
1. Verifies the cited file and line range actually exist.
2. Verifies the claimed evidence matches the real source code lines (anti-hallucination).
3. Verifies category plausibility against real code operations on/near those lines.
4. Checks surrounding scope for concrete sanitization/validation protections.
5. Rejects fabricated/unsupported findings and deduplicates overlapping findings.
6. Assigns clear verification statuses:
   - Evidence-supported
   - Potential
   - Uncertain
   - Rejected
"""

from __future__ import annotations

import re

from .models import SEVERITY_ORDER, Finding, PromptInjectionAlert

# Minimum code-operation plausibility markers per CWE so LLM hallucinations are caught
CWE_PLAUSIBILITY_HINTS: dict[str, re.Pattern[str]] = {
    "CWE-89": re.compile(r"\b(execute|executemany|executescript|query|raw|SELECT|INSERT|UPDATE|DELETE|sql)\b", re.I),
    "CWE-78": re.compile(r"\b(system|popen|subprocess|shell|exec|execSync|spawn|cmd|bash|sh)\b", re.I),
    "CWE-22": re.compile(r"\b(open|Path|readFile|writeFile|send_file|read_text|read_bytes|write_text|copy|move|remove|unlink|path\.join)\b", re.I),
    "CWE-79": re.compile(r"(\.innerHTML|\.outerHTML|document\.write|dangerouslySetInnerHTML|render_template_string|Markup|mark_safe|res\.send|<\s*(div|h[1-6]|p|span|script|html|body))", re.I),
    "CWE-502": re.compile(r"\b(pickle|cPickle|marshal|shelve|yaml\.load|unserialize|deserialize)\b", re.I),
    "CWE-918": re.compile(r"\b(requests\.|urlopen|httpx\.|aiohttp|fetch\s*\(|axios\.|http\.get)\b", re.I),
    "CWE-94": re.compile(r"\b(eval|exec|compile|Function)\s*\(", re.I),
    "CWE-798": re.compile(r"(password|passwd|pwd|secret|api_?key|token|private_?key|AKIA|gh[pousr]_|sk-|BEGIN .*PRIVATE KEY)", re.I),
}

SAFE_GUARD_PATTERNS: dict[str, re.Pattern[str]] = {
    "CWE-89": re.compile(r"(execute\s*\(\s*['\"][^'\"{}%]+(\?|%s|:\w+|\$\d+)[^'\"{}%]*['\"]\s*,)", re.I),
    "CWE-78": re.compile(r"(shell\s*=\s*False|shlex\.quote|execFile\s*\()", re.I),
    "CWE-22": re.compile(r"(is_relative_to|commonpath|secure_filename|os\.path\.basename)", re.I),
    "CWE-79": re.compile(r"(html\.escape|markupsafe\.escape|bleach\.clean|DOMPurify\.sanitize|render_template\s*\(\s*['\"][^'\"]+\.html)", re.I),
    "CWE-502": re.compile(r"(yaml\.safe_load|SafeLoader|json\.loads)", re.I),
    "CWE-94": re.compile(r"(ast\.literal_eval|JSON\.parse)", re.I),
    "CWE-798": re.compile(r"(os\.getenv|os\.environ|process\.env)", re.I),
}


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def _evidence_matches_source(evidence: str, source_lines: list[str], line_start: int, line_end: int) -> bool:
    """Check whether the claimed evidence snippet actually exists in the cited line window."""
    if not evidence.strip():
        return False
    # Allow ±2 lines tolerance for slight LLM line offset
    win_start = max(1, line_start - 2)
    win_end = min(len(source_lines), line_end + 2)
    window_text = _normalize_ws("\n".join(source_lines[win_start - 1 : win_end]))
    ev_norm = _normalize_ws(evidence)
    if ev_norm in window_text:
        return True
    # Check meaningful token overlap if multiline/trimmed snippet
    ev_tokens = [t for t in re.findall(r"[A-Za-z0-9_]+", ev_norm) if len(t) >= 2]
    if not ev_tokens:
        return False
    matched = sum(1 for t in ev_tokens if t in window_text)
    return (matched / len(ev_tokens)) >= 0.75


def _realign_line_number(evidence: str, source_lines: list[str], line_start: int) -> int:
    """Snap a slightly off-by-1/2 LLM line number to the exact matching source line."""
    ev_first = _normalize_ws(evidence.splitlines()[0]) if evidence.strip() else ""
    if not ev_first:
        return line_start
    for offset in (0, -1, 1, -2, 2):
        cand = line_start + offset
        if 1 <= cand <= len(source_lines):
            if ev_first in _normalize_ws(source_lines[cand - 1]):
                return cand
    return line_start


class FindingVerifier:
    """Independent post-analysis verifier and deduplicator."""

    def verify_all(
        self,
        findings: list[Finding],
        sources_by_name: dict[str, str],
        injection_alerts: list[PromptInjectionAlert],
    ) -> tuple[list[Finding], list[Finding]]:
        """
        Verify and deduplicate candidate findings.
        Returns (accepted_findings, rejected_findings).
        """
        pi_files = {a.file_name for a in injection_alerts}
        accepted: list[Finding] = []
        rejected: list[Finding] = []

        for finding in findings:
            verdict = self._verify_one(finding, sources_by_name, has_pi=(finding.file_name in pi_files))
            if verdict.verification_status == "Rejected":
                rejected.append(verdict)
            else:
                accepted.append(verdict)

        deduped = self._deduplicate(accepted)
        deduped.sort(
            key=lambda f: (
                SEVERITY_ORDER.get(f.severity, 9),
                -f.confidence,
                f.file_name,
                f.line_start,
            )
        )
        return deduped, rejected

    def _verify_one(
        self,
        finding: Finding,
        sources_by_name: dict[str, str],
        has_pi: bool,
    ) -> Finding:
        # 1. File existence check
        if finding.file_name not in sources_by_name:
            finding.verification_status = "Rejected"
            finding.verification_notes = f"Rejected: cited file `{finding.file_name}` does not exist in scanned inputs."
            return finding

        source_lines = sources_by_name[finding.file_name].splitlines()
        total_lines = len(source_lines)

        # 2. Line bounds check
        if finding.line_start < 1 or finding.line_start > total_lines:
            finding.verification_status = "Rejected"
            finding.verification_notes = (
                f"Rejected: cited line {finding.line_start} is outside file bounds (1..{total_lines})."
            )
            return finding
        finding.line_end = min(max(finding.line_end, finding.line_start), total_lines)

        # 3. Verbatim evidence match check
        if not _evidence_matches_source(finding.evidence, source_lines, finding.line_start, finding.line_end):
            finding.verification_status = "Rejected"
            finding.verification_notes = (
                "Rejected: claimed source-code evidence does not match the actual code at the cited line."
            )
            return finding

        # Snap line number and refresh exact verbatim evidence from real file
        snapped = _realign_line_number(finding.evidence, source_lines, finding.line_start)
        if snapped != finding.line_start:
            span = finding.line_end - finding.line_start
            finding.line_start = snapped
            finding.line_end = min(total_lines, snapped + span)
        finding.evidence = "\n".join(source_lines[finding.line_start - 1 : finding.line_end]).strip()

        # Surrounding context window (±6 lines) for plausibility & guard verification
        ctx_start = max(1, finding.line_start - 6)
        ctx_end = min(total_lines, finding.line_end + 6)
        context_window = "\n".join(source_lines[ctx_start - 1 : ctx_end])

        # 4. Category plausibility check
        hint_pat = CWE_PLAUSIBILITY_HINTS.get(finding.cwe_id)
        if hint_pat is not None and not hint_pat.search(context_window):
            if finding.detector == "ollama_deep":
                finding.verification_status = "Rejected"
                finding.verification_notes = (
                    f"Rejected: no recognizable code operation supporting {finding.cwe_id} near line {finding.line_start}."
                )
                return finding

        # 5. Safe-API / Sanitizer cross-check (especially strict for LLM-only hypotheses)
        guard_pat = SAFE_GUARD_PATTERNS.get(finding.cwe_id)
        if guard_pat is not None and guard_pat.search(finding.evidence):
            finding.verification_status = "Rejected"
            finding.verification_notes = (
                f"Rejected: cited line uses a verified safe pattern/sanitizer for {finding.cwe_id}."
            )
            return finding
        if finding.detector == "ollama_deep" and guard_pat is not None and guard_pat.search(context_window):
            finding.verification_status = "Rejected"
            finding.verification_notes = (
                f"Rejected: surrounding scope contains a recognized safeguard for {finding.cwe_id}."
            )
            return finding

        # 6. Final verification status calibration
        notes: list[str] = ["Verified file, line range, and verbatim source evidence."]
        if has_pi:
            notes.append("Prompt-injection attempt detected in file; static evidence preserved against suppression.")

        if finding.detector in ("static_ast", "static_js", "hybrid"):
            if finding.confidence >= 0.78:
                finding.verification_status = "Evidence-supported"
                notes.append("Confirmed by deterministic source-to-sink static evidence.")
            else:
                finding.verification_status = "Potential"
                notes.append("Dangerous sink verified; taint origin requires contextual review.")
        else:
            # LLM-only finding: never auto-elevate to Evidence-supported without static corroboration
            if hint_pat is not None and hint_pat.search(finding.evidence):
                finding.verification_status = "Potential"
                finding.confidence = min(finding.confidence, 0.74)
                notes.append("LLM finding corroborated by plausible operation at exact line; manual confirmation advised.")
            else:
                finding.verification_status = "Uncertain"
                finding.confidence = min(finding.confidence, 0.55)
                notes.append("LLM hypothesis with valid line citation but no deterministic sink confirmation.")

        finding.verification_notes = " ".join(notes)
        return finding

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        """Merge overlapping findings on the same file, CWE, and line range (±2 lines)."""
        merged: list[Finding] = []
        status_rank = {"Evidence-supported": 3, "Potential": 2, "Uncertain": 1, "Rejected": 0}

        for cand in findings:
            duplicate_of: Finding | None = None
            for existing in merged:
                if existing.file_name != cand.file_name:
                    continue
                if existing.cwe_id != cand.cwe_id:
                    continue
                if abs(existing.line_start - cand.line_start) <= 2:
                    duplicate_of = existing
                    break

            if duplicate_of is None:
                merged.append(cand)
            else:
                # Keep higher-authority finding and enrich metadata
                cand_better = (
                    status_rank.get(cand.verification_status, 0),
                    cand.confidence,
                ) > (
                    status_rank.get(duplicate_of.verification_status, 0),
                    duplicate_of.confidence,
                )
                if cand_better:
                    idx = merged.index(duplicate_of)
                    # Preserve RAG references from both
                    cand.rag_references = cand.rag_references or duplicate_of.rag_references
                    merged[idx] = cand
                else:
                    if cand.detector == "ollama_deep" and duplicate_of.detector != "hybrid":
                        duplicate_of.detector = "hybrid"
                        duplicate_of.verification_notes += " Independently corroborated by local LLM analysis."
                    if not duplicate_of.rag_references and cand.rag_references:
                        duplicate_of.rag_references = cand.rag_references
        return merged
