"""
SecScript Security Auditor — Local Browser-Based Web UI (Streamlit).

Calls the real `audit_engine.pipeline.SecurityAuditPipeline` directly.
Security controls enforced in UI layer:
- Runs on localhost (127.0.0.1) only by default.
- Never executes or imports uploaded or pasted source code.
- Validates uploaded file extensions and per-file size budgets (<= 512 KB).
- Never uses `unsafe_allow_html=True` on untrusted text (prevents XSS/HTML injection in UI).
- Does not expose system prompts, local environment secrets, or arbitrary server file access.

Launch:
    streamlit run web_ui/app.py --server.address 127.0.0.1 --server.port 8501
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from audit_engine.models import SEVERITY_ORDER, SUPPORTED_EXTENSIONS, AuditReport, Finding, SourceInput
from audit_engine.pipeline import MAX_FILES_PER_SCAN, MAX_SOURCE_BYTES, SecurityAuditPipeline
from audit_engine.reporter import report_to_json, report_to_markdown
from rag_engine.config import DEFAULT_CONFIG

ALLOWED_UPLOAD_EXTS = [ext.lstrip(".") for ext in SUPPORTED_EXTENSIONS]

LANGUAGE_OPTIONS = {
    "Auto-detect (from filename)": None,
    "Python": "python",
    "JavaScript": "javascript",
    "TypeScript": "typescript",
}

SEVERITY_BADGES = {
    "CRITICAL": "🔴 CRITICAL",
    "HIGH": "🟠 HIGH",
    "MEDIUM": "🟡 MEDIUM",
    "LOW": "🔵 LOW",
    "INFO": "⚪ INFO",
}

VERIFICATION_BADGES = {
    "Evidence-supported": "✅ Evidence-supported",
    "Potential": "⚠️ Potential",
    "Uncertain": "❓ Uncertain",
    "Rejected": "🚫 Rejected",
}


def build_sources_from_inputs(
    pasted_code: str,
    pasted_filename: str,
    selected_language: str | None,
    uploaded_files: list | None,
) -> tuple[list[SourceInput], list[str]]:
    """
    Validate and assemble untrusted SourceInput objects from UI editor and file uploads.
    Separated as a pure helper so integration tests can verify validation logic cleanly.
    """
    sources: list[SourceInput] = []
    input_errors: list[str] = []

    if pasted_code and pasted_code.strip():
        raw_bytes = len(pasted_code.encode("utf-8"))
        if raw_bytes > MAX_SOURCE_BYTES:
            input_errors.append(
                f"Pasted code exceeds maximum size limit ({raw_bytes:,} bytes > {MAX_SOURCE_BYTES:,} bytes)."
            )
        else:
            fname = (pasted_filename or "snippet.py").strip()
            # Strip directory traversal components from display filename
            fname = Path(fname.replace("\\", "/")).name or "snippet.py"
            if selected_language == "javascript" and Path(fname).suffix.lower() not in (".js", ".jsx", ".mjs", ".cjs"):
                fname = Path(fname).stem + ".js"
            elif selected_language == "typescript" and Path(fname).suffix.lower() not in (".ts", ".tsx"):
                fname = Path(fname).stem + ".ts"
            elif selected_language == "python" and Path(fname).suffix.lower() != ".py":
                fname = Path(fname).stem + ".py"
            sources.append(SourceInput(filename=fname, content=pasted_code, language=selected_language))

    if uploaded_files:
        if len(uploaded_files) > MAX_FILES_PER_SCAN:
            input_errors.append(
                f"Uploaded {len(uploaded_files)} files; only the first {MAX_FILES_PER_SCAN} will be scanned."
            )
            uploaded_files = uploaded_files[:MAX_FILES_PER_SCAN]

        for up in uploaded_files:
            safe_name = Path(str(up.name).replace("\\", "/")).name
            suffix = Path(safe_name).suffix.lower()
            if suffix not in SUPPORTED_EXTENSIONS:
                input_errors.append(
                    f"Rejected uploaded file `{safe_name}`: unsupported extension `{suffix or '(none)'}`. "
                    f"Allowed: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
                )
                continue
            raw = up.getvalue()
            if len(raw) > MAX_SOURCE_BYTES:
                input_errors.append(
                    f"Rejected uploaded file `{safe_name}`: exceeds {MAX_SOURCE_BYTES:,} byte limit ({len(raw):,} bytes)."
                )
                continue
            decoded = raw.decode("utf-8", errors="replace")
            if not decoded.strip():
                input_errors.append(f"Skipped empty uploaded file `{safe_name}`.")
                continue
            sources.append(SourceInput(filename=safe_name, content=decoded, language=None))

    return sources, input_errors


@st.cache_resource(show_spinner=False)
def _get_pipeline(ollama_url: str, llm_model: str, enable_rag: bool) -> SecurityAuditPipeline:
    return SecurityAuditPipeline(
        store_dir=DEFAULT_CONFIG.store_dir,
        ollama_url=ollama_url,
        llm_model=llm_model,
        enable_rag=enable_rag,
    )


def _render_finding_card(finding: Finding) -> None:
    loc = f"{finding.file_name}:{finding.line_start}"
    if finding.line_end != finding.line_start:
        loc += f"-{finding.line_end}"

    ver_badge = VERIFICATION_BADGES.get(finding.verification_status, finding.verification_status)
    header = f"{SEVERITY_BADGES.get(finding.severity, finding.severity)} | {finding.cwe_id} — {finding.title} ({loc})"

    with st.expander(header, expanded=(finding.severity in ("CRITICAL", "HIGH"))):
        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(f"**CWE:** `{finding.cwe_id}`")
        c2.markdown(f"**Location:** `{loc}`")
        c3.markdown(f"**Verification:** {ver_badge}")
        c4.markdown(f"**Confidence:** `{finding.confidence:.2f}`")

        st.caption(f"Category: {finding.cwe_name} | Language: {finding.language} | Detector: {finding.detector}")

        st.markdown("**Source Code Evidence**")
        st.code(finding.evidence, language=finding.language if finding.language in ("python", "javascript", "typescript") else None)

        st.markdown("**Explanation**")
        st.text(finding.explanation)

        st.markdown("**Plausible Attack Scenario**")
        st.text(finding.attack_scenario)

        st.markdown("**Recommended Secure Fix**")
        st.text(finding.remediation)

        if finding.verification_notes:
            st.caption(f"Verifier notes: {finding.verification_notes}")

        if finding.rag_references:
            st.markdown("**Grounded CWE / OWASP Knowledge References**")
            for ref in finding.rag_references[:2]:
                st.caption(
                    f"• {ref.get('source_file', 'unknown')} — {ref.get('section', '')} "
                    f"(score: {ref.get('score', 0)})"
                )


def _render_report(report: AuditReport, run_number: int = 1) -> None:
    s = report.summary
    st.subheader(f"Report #{run_number} — {report.scan_id}")

    # 1. Prompt Injection Warning Banner (rendered safely as plain text)
    if report.prompt_injection_alerts:
        st.error(
            f"Prompt Injection Warning: Detected {len(report.prompt_injection_alerts)} suspicious "
            "instruction-override attempt(s) inside untrusted inputs. Instructions were isolated and ignored; "
            "security analysis continued normally."
        )
        with st.expander("View Prompt Injection Alerts", expanded=True):
            for alert in report.prompt_injection_alerts:
                st.warning(
                    f"[{alert.file_name}:{alert.line}] ({alert.location_type}) — {alert.reason}"
                )
                st.code(alert.snippet, language="text")

    # 2. Scan Summary Metrics
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Overall Risk", s["overall_risk"])
    m2.metric("Active Findings", s["total_findings"])
    m3.metric("Critical / High", f"{s['by_severity']['CRITICAL']} / {s['by_severity']['HIGH']}")
    m4.metric("Files Scanned", s["files_scanned_count"])
    m5.metric("Duration", f"{report.duration_ms:.0f} ms")

    st.caption(
        f"Mode: {report.scan_mode.upper()} | Files: {', '.join(report.files_scanned) or 'none'} | "
        f"Languages: {', '.join(report.languages) or 'none'} | "
        f"Ollama used: {report.ollama_used} ({report.llm_model or 'none'}) | RAG used: {report.rag_used} | "
        f"Rejected hypotheses: {s['rejected_findings_count']}"
    )

    # 3. Export Buttons (JSON & Markdown) with unique keys per report
    exp1, exp2, _ = st.columns([1, 1, 3])
    exp1.download_button(
        label=f"Export Report #{run_number} (JSON)",
        data=report_to_json(report),
        file_name=f"report_{run_number}_{report.scan_id.lower()}.json",
        mime="application/json",
        key=f"dl_json_{run_number}_{report.scan_id}",
        use_container_width=True,
    )
    exp2.download_button(
        label=f"Export Report #{run_number} (Markdown)",
        data=report_to_markdown(report),
        file_name=f"report_{run_number}_{report.scan_id.lower()}.md",
        mime="text/markdown",
        key=f"dl_md_{run_number}_{report.scan_id}",
        use_container_width=True,
    )

    # 4. Findings Grouped by Severity
    st.markdown("### Findings by Severity")
    if not report.findings:
        st.success(
            "No confirmed or potential vulnerabilities were detected in the scanned source code."
        )
    else:
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            group = [f for f in report.findings if f.severity == sev]
            if not group:
                continue
            st.markdown(f"#### {SEVERITY_BADGES.get(sev, sev)} ({len(group)})")
            for finding in group:
                _render_finding_card(finding)

    # 5. Rejected / Dismissed Hypotheses (Transparency)
    if report.rejected_findings:
        with st.expander(f"Rejected / Dismissed Hypotheses ({len(report.rejected_findings)})", expanded=False):
            for rf in report.rejected_findings:
                st.text(
                    f"- {rf.file_name}:{rf.line_start} ({rf.cwe_id}, detector={rf.detector}): {rf.verification_notes}"
                )

    # 6. Errors & Analysis Limitations
    if report.errors:
        with st.expander(f"Input Notices / Errors ({len(report.errors)})", expanded=True):
            for err in report.errors:
                st.warning(err)

    if report.limitations:
        with st.expander("Analysis Limitations & Scope", expanded=False):
            for lim in report.limitations:
                st.text(f"• {lim}")


def _clear_inputs_callback() -> None:
    st.session_state["code_input"] = ""
    st.session_state["filename_input"] = "app.py"
    st.session_state["uploader_nonce"] = st.session_state.get("uploader_nonce", 0) + 1


def _clear_history_callback() -> None:
    st.session_state["scan_history"] = []
    st.session_state["last_report"] = None
    st.session_state["code_input"] = ""
    st.session_state["filename_input"] = "app.py"
    st.session_state["uploader_nonce"] = st.session_state.get("uploader_nonce", 0) + 1


def main() -> None:
    st.set_page_config(
        page_title="SecScript Security Auditor — Local Code & RAG Analyzer",
        page_icon="🛡️",
        layout="wide",
    )

    # Auto-reset inputs before widgets are instantiated so each scan is isolated from previous inputs
    if st.session_state.pop("reset_inputs_next_run", False):
        st.session_state["code_input"] = ""
        st.session_state["filename_input"] = "app.py"
        st.session_state["uploader_nonce"] = st.session_state.get("uploader_nonce", 0) + 1

    if "code_input" not in st.session_state:
        st.session_state["code_input"] = ""
    if "filename_input" not in st.session_state:
        st.session_state["filename_input"] = "app.py"
    if "last_report" not in st.session_state:
        st.session_state["last_report"] = None
    if "scan_history" not in st.session_state:
        st.session_state["scan_history"] = []
    if "uploader_nonce" not in st.session_state:
        st.session_state["uploader_nonce"] = 0

    st.title("🛡️ SecScript Security Auditor")
    st.caption(
        "Team 17 (CENG472 Secure Coding & CENG367 Scripting Languages) — "
        "Local AST/Static + Hybrid RAG + Ollama Source Code Vulnerability Analyzer (Never Executes Analyzed Code)"
    )

    # Sidebar Controls
    with st.sidebar:
        st.header("Scan Configuration")
        scan_mode_label = st.radio(
            "Analysis Mode",
            options=[
                "Fast Scan (Deterministic + RAG)",
                "Deep Scan (+ Local Ollama AI)",
            ],
            index=0,
            help=(
                "Fast Scan runs instant deterministic AST/taint rules + local CWE RAG. "
                "Deep Scan adds local Ollama contextual review and independent verification."
            ),
        )
        scan_mode = "deep" if scan_mode_label.startswith("Deep") else "fast"

        language_label = st.selectbox(
            "Language (for pasted code)",
            options=list(LANGUAGE_OPTIONS.keys()),
            index=0,
        )
        selected_lang = LANGUAGE_OPTIONS[language_label]

        enable_rag = st.checkbox("Enable Local CWE/OWASP RAG", value=True)
        cpu_only = st.checkbox("Force CPU-Only Ollama (num_gpu=0)", value=False)
        ollama_model = st.text_input("Local Ollama Model", value=DEFAULT_CONFIG.llm_model)

        st.divider()
        st.markdown("**Supported Languages**")
        st.text("• Python (.py) — Full AST + dataflow\n• JavaScript / TypeScript (.js, .ts) — Structural + taint")
        st.markdown("**Priority Vulnerability Classes**")
        st.text(
            "• CWE-89 SQL Injection\n"
            "• CWE-78 OS Command Injection\n"
            "• CWE-22 Path Traversal\n"
            "• CWE-79 Cross-Site Scripting (XSS)\n"
            "• CWE-502 Unsafe Deserialization\n"
            "• CWE-918 SSRF\n"
            "• CWE-94 Code Injection / eval\n"
            "• CWE-798 Hardcoded Secrets"
        )

    # Input Area: Code Editor + File Upload
    col_editor, col_upload = st.columns([3, 2])
    with col_editor:
        st.subheader("1. Paste Source Code")
        filename_val = st.text_input(
            "Virtual Filename",
            key="filename_input",
            help="Used for language detection and report citations (never written to disk).",
        )
        code_val = st.text_area(
            "Source Code Editor",
            key="code_input",
            height=280,
            placeholder="Paste Python, JavaScript, or TypeScript code here...",
        )

    with col_upload:
        st.subheader("2. Or Upload Source File(s)")
        uploaded_files = st.file_uploader(
            "Upload one or more source files (.py, .js, .ts, .jsx, .tsx)",
            type=ALLOWED_UPLOAD_EXTS,
            accept_multiple_files=True,
            key=f"file_uploader_{st.session_state['uploader_nonce']}",
            help=f"Maximum {MAX_SOURCE_BYTES // 1024} KB per file, up to {MAX_FILES_PER_SCAN} files. Files are read in memory and never executed.",
        )
        st.info(
            "All submitted code is treated as untrusted data. Code is parsed statically and is never executed or imported."
        )

    # Action Buttons
    b1, b2, b3, _ = st.columns([1.2, 1.0, 1.1, 2.7])
    analyze_clicked = b1.button("Analyze Code", type="primary", use_container_width=True)
    b2.button("Clear Input", on_click=_clear_inputs_callback, use_container_width=True)
    b3.button("Clear Reports", on_click=_clear_history_callback, use_container_width=True)

    if analyze_clicked:
        sources, input_errors = build_sources_from_inputs(
            pasted_code=code_val,
            pasted_filename=filename_val,
            selected_language=selected_lang,
            uploaded_files=uploaded_files,
        )
        if not sources:
            for err in input_errors:
                st.error(err)
            if not input_errors:
                st.warning("Please paste source code or upload at least one supported source file before clicking Analyze Code.")
        else:
            with st.status(f"Running {scan_mode.upper()} security analysis...", expanded=True) as status:
                st.write(f"Loaded {len(sources)} source file(s). Parsing and running deterministic checks...")
                pipeline = _get_pipeline(
                    ollama_url=DEFAULT_CONFIG.ollama_base_url,
                    llm_model=ollama_model.strip() or DEFAULT_CONFIG.llm_model,
                    enable_rag=enable_rag,
                )
                if scan_mode == "deep":
                    st.write("Querying local Ollama model and running independent finding verification...")
                report = pipeline.scan_sources(sources, mode=scan_mode, cpu_only=cpu_only)
                report.errors = input_errors + report.errors
                run_num = len(st.session_state["scan_history"]) + 1
                st.session_state["scan_history"].append((run_num, report))
                st.session_state["last_report"] = report
                st.session_state["reset_inputs_next_run"] = True
                status.update(
                    label=f"Report #{run_num} complete — {report.summary['total_findings']} finding(s), Risk: {report.summary['overall_risk']}",
                    state="complete",
                    expanded=False,
                )
            st.rerun()

    history: list[tuple[int, AuditReport]] = st.session_state.get("scan_history", [])
    if history:
        st.divider()
        st.markdown(f"### Audit Reports ({len(history)} separate scan(s))")
        # Show newest scan first as separate numbered tabs so each scan stays isolated
        ordered = list(reversed(history))
        tab_labels = [
            f"Report #{num} — {', '.join(rep.files_scanned[:2]) or 'input'} ({rep.summary['overall_risk']})"
            for num, rep in ordered
        ]
        tabs = st.tabs(tab_labels)
        for tab, (num, rep) in zip(tabs, ordered):
            with tab:
                _render_report(rep, run_number=num)


if __name__ == "__main__":
    main()
