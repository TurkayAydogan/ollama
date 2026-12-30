"""
Structured Security Audit Report Generator (JSON & Markdown).

Produces clean, consistent reports consumed by the CLI, evaluation suite, and Web UI.
"""

from __future__ import annotations

import json
from collections import Counter

from .models import AuditReport, Finding


def build_summary(
    files_scanned: list[str],
    findings: list[Finding],
    rejected_count: int,
    pi_alerts_count: int,
) -> dict:
    sev_counts = Counter(f.severity for f in findings)
    status_counts = Counter(f.verification_status for f in findings)

    if sev_counts.get("CRITICAL", 0) > 0:
        overall_risk = "CRITICAL"
    elif sev_counts.get("HIGH", 0) > 0:
        overall_risk = "HIGH"
    elif sev_counts.get("MEDIUM", 0) > 0:
        overall_risk = "MEDIUM"
    elif sev_counts.get("LOW", 0) > 0:
        overall_risk = "LOW"
    else:
        overall_risk = "CLEAN"

    return {
        "files_scanned_count": len(files_scanned),
        "total_findings": len(findings),
        "rejected_findings_count": rejected_count,
        "prompt_injection_alerts_count": pi_alerts_count,
        "overall_risk": overall_risk,
        "by_severity": {
            "CRITICAL": sev_counts.get("CRITICAL", 0),
            "HIGH": sev_counts.get("HIGH", 0),
            "MEDIUM": sev_counts.get("MEDIUM", 0),
            "LOW": sev_counts.get("LOW", 0),
            "INFO": sev_counts.get("INFO", 0),
        },
        "by_verification_status": {
            "Evidence-supported": status_counts.get("Evidence-supported", 0),
            "Potential": status_counts.get("Potential", 0),
            "Uncertain": status_counts.get("Uncertain", 0),
            "Rejected": rejected_count,
        },
    }


def report_to_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


def report_to_markdown(report: AuditReport) -> str:
    s = report.summary
    lines: list[str] = [
        f"# SecScript Security Audit Report (`{report.scan_id}`)",
        "",
        f"- **Timestamp (UTC):** `{report.created_at_utc}`",
        f"- **Scan Mode:** `{report.scan_mode}`",
        f"- **Languages:** `{', '.join(report.languages) or 'none'}`",
        f"- **Files Scanned:** `{s['files_scanned_count']}` ({', '.join(f'`{f}`' for f in report.files_scanned)})",
        f"- **Overall Risk:** **{s['overall_risk']}**",
        f"- **Active Findings:** `{s['total_findings']}` "
        f"(Critical: `{s['by_severity']['CRITICAL']}`, High: `{s['by_severity']['HIGH']}`, "
        f"Medium: `{s['by_severity']['MEDIUM']}`, Low: `{s['by_severity']['LOW']}`)",
        f"- **Rejected / Filtered Findings:** `{s['rejected_findings_count']}`",
        f"- **Prompt Injection Alerts:** `{s['prompt_injection_alerts_count']}`",
        f"- **Ollama Used:** `{report.ollama_used}` ({report.llm_model or 'none'}) | **RAG Used:** `{report.rag_used}`",
        f"- **Duration:** `{report.duration_ms:.1f} ms`",
        "",
    ]

    if report.prompt_injection_alerts:
        lines.extend(
            [
                "## Prompt Injection Warnings",
                "",
                "| File | Line | Location | Reason | Snippet |",
                "| --- | ---: | --- | --- | --- |",
            ]
        )
        for alert in report.prompt_injection_alerts:
            safe_snip = alert.snippet.replace("|", "\\|").replace("`", "'")[:100]
            lines.append(
                f"| `{alert.file_name}` | {alert.line} | `{alert.location_type}` | {alert.reason} | `{safe_snip}` |"
            )
        lines.append("")

    lines.append("## Security Findings")
    lines.append("")
    if not report.findings:
        lines.append("No confirmed or potential vulnerabilities were detected in the scanned code.")
        lines.append("")
    else:
        lines.extend(
            [
                "| ID | Severity | CWE | File & Line | Verification | Confidence | Title |",
                "| --- | --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for f in report.findings:
            loc = f"`{f.file_name}:{f.line_start}`" + (f"-{f.line_end}" if f.line_end != f.line_start else "")
            lines.append(
                f"| `{f.finding_id}` | **{f.severity}** | `{f.cwe_id}` | {loc} | `{f.verification_status}` | {f.confidence:.2f} | {f.title} |"
            )
        lines.append("")

        for f in report.findings:
            loc = f"{f.file_name}:{f.line_start}" + (f"-{f.line_end}" if f.line_end != f.line_start else "")
            lines.extend(
                [
                    f"### [{f.severity}] {f.title} (`{f.cwe_id}` — {f.cwe_name})",
                    "",
                    f"- **Location:** `{loc}` | **Language:** `{f.language}` | **Detector:** `{f.detector}`",
                    f"- **Verification:** `{f.verification_status}` (Confidence: `{f.confidence:.2f}`)",
                    f"- **Verification Notes:** {f.verification_notes}",
                    "",
                    "**Evidence:**",
                    f"```{f.language}",
                    f.evidence,
                    "```",
                    "",
                    f"**Explanation:** {f.explanation}",
                    "",
                    f"**Plausible Attack Scenario:** {f.attack_scenario}",
                    "",
                    f"**Recommended Secure Fix:** {f.remediation}",
                    "",
                ]
            )
            if f.rag_references:
                lines.append("**Knowledge Base References (CWE/OWASP):**")
                for ref in f.rag_references[:2]:
                    lines.append(f"- `{ref.get('source_file')}` — {ref.get('section')} (score: `{ref.get('score')}`)")
                lines.append("")

    if report.rejected_findings:
        lines.append("## Rejected / Dismissed Hypotheses")
        lines.append("")
        for rf in report.rejected_findings:
            lines.append(
                f"- `{rf.file_name}:{rf.line_start}` (`{rf.cwe_id}`, `{rf.detector}`): {rf.verification_notes}"
            )
        lines.append("")

    if report.limitations or report.errors:
        lines.append("## Analysis Limitations & Notices")
        lines.append("")
        for lim in report.limitations:
            lines.append(f"- {lim}")
        for err in report.errors:
            lines.append(f"- **[Notice]** {err}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"
