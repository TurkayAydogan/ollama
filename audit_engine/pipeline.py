"""
End-to-End Source Code Security Audit Pipeline & CLI (SecScript Security Auditor).

Orchestrates:
1. Safe source ingestion (size limits, extension checks, path traversal defense, NO code execution)
2. Prompt injection scanning & untrusted data isolation
3. Deterministic static & dataflow analysis (Python AST + JS/TS scanner, multi-file support)
4. Local Hybrid RAG retrieval of CWE/OWASP guidance (graceful BM25 fallback)
5. Optional Deep Scan with local Ollama LLM (graceful fallback when unavailable)
6. Independent Finding Verification & deduplication
7. Structured JSON & Markdown report generation

Usage:
    python -m audit_engine.pipeline path/to/code_or_dir --mode fast
    python -m audit_engine.pipeline path/to/code_or_dir --mode deep --cpu-only --md-out report.md --json-out report.json
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from rag_engine.config import DEFAULT_CONFIG
from rag_engine.security import normalize_text
from .js_analyzer import analyze_js_source
from .models import (
    SUPPORTED_EXTENSIONS,
    AuditReport,
    Finding,
    ParsedContext,
    PromptInjectionAlert,
    SourceInput,
)
from .ollama_auditor import OllamaSecurityAuditor
from .prompt_guard import scan_for_prompt_injection
from .python_analyzer import analyze_python_source
from .rag_advisor import SecurityRAGAdvisor
from .reporter import build_summary, report_to_json, report_to_markdown
from .verifier import FindingVerifier

MAX_SOURCE_BYTES = 512 * 1024  # 512 KB per analyzed source file
MAX_FILES_PER_SCAN = 50
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", "dist", "build"}


def detect_language(filename: str, explicit: str | None = None) -> str | None:
    if explicit:
        norm = explicit.strip().lower()
        if norm in ("python", "py"):
            return "python"
        if norm in ("javascript", "js", "jsx"):
            return "javascript"
        if norm in ("typescript", "ts", "tsx"):
            return "typescript"
        return norm
    suffix = Path(filename).suffix.lower()
    return SUPPORTED_EXTENSIONS.get(suffix)


def load_source_paths(target: Path, base_dir: Path | None = None) -> tuple[list[SourceInput], list[str]]:
    """
    Safely read one source file or recursively read supported source files inside a directory.
    Enforces canonical path containment (when base_dir is set) and strict size/file budgets.
    Never executes or imports any analyzed file.
    """
    resolved_target = target.resolve()
    if base_dir is not None:
        resolved_base = base_dir.resolve()
        if not resolved_target.is_relative_to(resolved_base):
            raise PermissionError(f"Path traversal blocked: {target}")

    if not resolved_target.exists():
        raise FileNotFoundError(f"Target path not found: {target}")

    errors: list[str] = []
    sources: list[SourceInput] = []

    if resolved_target.is_file():
        candidates = [resolved_target]
        root_for_rel = resolved_target.parent
    else:
        candidates = []
        for p in sorted(resolved_target.rglob("*")):
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS:
                candidates.append(p)
        root_for_rel = resolved_target

    if len(candidates) > MAX_FILES_PER_SCAN:
        errors.append(
            f"Input contained {len(candidates)} supported files; capped at {MAX_FILES_PER_SCAN} files for safety."
        )
        candidates = candidates[:MAX_FILES_PER_SCAN]

    for fpath in candidates:
        lang = detect_language(fpath.name)
        if lang is None:
            errors.append(f"Unsupported file extension skipped: {fpath.name}")
            continue
        size = fpath.stat().st_size
        if size > MAX_SOURCE_BYTES:
            errors.append(f"Skipped oversized file `{fpath.name}` ({size} bytes > {MAX_SOURCE_BYTES} bytes limit).")
            continue
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"Failed to read `{fpath.name}`: {exc}")
            continue
        rel_name = fpath.relative_to(root_for_rel).as_posix()
        sources.append(SourceInput(filename=rel_name, content=content, language=lang))

    return sources, errors


class SecurityAuditPipeline:
    """Main backend entry point used by both CLI, tests, and Web UI."""

    def __init__(
        self,
        store_dir: Path = DEFAULT_CONFIG.store_dir,
        ollama_url: str = DEFAULT_CONFIG.ollama_base_url,
        llm_model: str = DEFAULT_CONFIG.llm_model,
        fallback_llm: str = DEFAULT_CONFIG.fallback_llm_model,
        cpu_only: bool = False,
        enable_rag: bool = True,
    ) -> None:
        self.store_dir = store_dir
        self.ollama_url = ollama_url
        self.llm_model = llm_model
        self.fallback_llm = fallback_llm
        self.cpu_only = cpu_only
        self.enable_rag = enable_rag
        self.verifier = FindingVerifier()
        self._rag: SecurityRAGAdvisor | None = None
        if enable_rag:
            self._rag = SecurityRAGAdvisor(store_dir=store_dir, ollama_url=ollama_url, cpu_only=cpu_only)

    def scan_sources(
        self,
        sources: list[SourceInput],
        mode: str = "fast",
        cpu_only: bool | None = None,
    ) -> AuditReport:
        """Analyze one or more untrusted source inputs and return a verified AuditReport."""
        t0 = time.perf_counter()
        use_cpu = self.cpu_only if cpu_only is None else cpu_only
        scan_mode = "deep" if str(mode).strip().lower() == "deep" else "fast"
        scan_id = f"AUDIT-{uuid.uuid4().hex[:10].upper()}"
        created_at = datetime.now(timezone.utc).isoformat()

        parsed_contexts: list[ParsedContext] = []
        all_findings: list[Finding] = []
        all_pi_alerts: list[PromptInjectionAlert] = []
        limitations: list[str] = []
        errors: list[str] = []
        sources_by_name: dict[str, str] = {}
        languages_seen: set[str] = set()
        files_scanned: list[str] = []

        if not sources:
            errors.append("No source code provided for analysis.")

        # Validate & normalize all inputs first (multi-file helper map built across Python files)
        valid_sources: list[tuple[str, str, str]] = []
        for idx, src in enumerate(sources, 1):
            raw_name = (src.filename or f"snippet_{idx}.py").strip()
            # Prevent path traversal in uploaded filenames
            safe_name = raw_name.replace("\\", "/").lstrip("/")
            if ".." in safe_name.split("/"):
                safe_name = Path(safe_name).name or f"snippet_{idx}.py"

            content = normalize_text(src.content or "")
            if len(content.encode("utf-8")) > MAX_SOURCE_BYTES:
                errors.append(f"Skipped `{safe_name}`: exceeds {MAX_SOURCE_BYTES} byte size budget.")
                continue
            if not content.strip():
                errors.append(f"File `{safe_name}` is empty; nothing to analyze.")
                continue

            lang = detect_language(safe_name, src.language)
            if lang not in ("python", "javascript", "typescript"):
                errors.append(
                    f"Unsupported language `{lang or 'unknown'}` for `{safe_name}`. "
                    "Supported languages: Python (.py) and JavaScript/TypeScript (.js, .ts, .jsx, .tsx)."
                )
                continue

            valid_sources.append((safe_name, lang, content))
            sources_by_name[safe_name] = content
            languages_seen.add(lang)
            files_scanned.append(safe_name)

        # Stage 1 & 2: Prompt Injection scan + Deterministic Static Analysis
        # Two-pass helper sink collection across Python files enables cross-file 1-hop taint detection.
        shared_py_helpers: dict[str, list[tuple[int, str, str]]] = {}
        py_items = [(n, l, c) for (n, l, c) in valid_sources if l == "python"]
        if len(py_items) > 1:
            for fname, _, content in py_items:
                _, _, local_helpers = analyze_python_source(fname, content)
                for k, v in local_helpers.items():
                    shared_py_helpers.setdefault(k, []).extend(v)

        per_file_static: dict[str, list[Finding]] = {}
        for fname, lang, content in valid_sources:
            all_pi_alerts.extend(scan_for_prompt_injection(fname, content, language=lang))

            if lang == "python":
                ctx, fnds, _ = analyze_python_source(fname, content, external_helper_sinks=shared_py_helpers)
            else:
                ctx, fnds = analyze_js_source(fname, content, language=lang)
                lim_msg = (
                    "JavaScript/TypeScript support uses lightweight lexical & taint analysis "
                    "(not a full TypeScript compiler AST); complex dynamic patterns may require manual review."
                )
                if lim_msg not in limitations:
                    limitations.append(lim_msg)

            if ctx.syntax_error:
                errors.append(f"`{fname}`: {ctx.syntax_error} (fallback token checks applied).")
            parsed_contexts.append(ctx)
            per_file_static[fname] = fnds
            all_findings.extend(fnds)

        # Stage 3: RAG Retrieval (enrich deterministic findings + supply context for Deep Scan)
        rag_used = False
        per_file_rag: dict[str, list[dict]] = {}
        if self._rag is not None and valid_sources:
            if not self._rag.rag_available and self._rag.status_note:
                limitations.append(self._rag.status_note)
            else:
                # Cache RAG lookups by CWE ID to avoid redundant embedding calls
                cwe_rag_cache: dict[str, list[dict]] = {}
                for fnd in all_findings:
                    if fnd.cwe_id not in cwe_rag_cache:
                        q = f"{fnd.cwe_id} {fnd.cwe_name} {fnd.language} secure coding remediation"
                        refs, rag_pi, lim = self._rag.retrieve_guidance(q, top_k=2)
                        all_pi_alerts.extend(rag_pi)
                        if lim and lim not in limitations:
                            limitations.append(lim)
                        cwe_rag_cache[fnd.cwe_id] = [r.to_dict() for r in refs]
                    if cwe_rag_cache[fnd.cwe_id]:
                        fnd.rag_references = cwe_rag_cache[fnd.cwe_id]
                        rag_used = True
                        per_file_rag.setdefault(fnd.file_name, []).extend(cwe_rag_cache[fnd.cwe_id])

                # For deep scan on files with 0 static findings, fetch concise language security guidance
                if scan_mode == "deep":
                    for fname, lang, _ in valid_sources:
                        if fname not in per_file_rag:
                            q = f"{lang} secure coding OWASP CWE SQL command injection path traversal SSRF"
                            refs, rag_pi, lim = self._rag.retrieve_guidance(q, top_k=2)
                            all_pi_alerts.extend(rag_pi)
                            if lim and lim not in limitations:
                                limitations.append(lim)
                            if refs:
                                per_file_rag[fname] = [r.to_dict() for r in refs]
                                rag_used = True

        # Stage 4: Optional Deep Scan via local Ollama LLM
        ollama_used = False
        active_llm: str | None = None
        if scan_mode == "deep" and valid_sources:
            auditor = OllamaSecurityAuditor(
                ollama_url=self.ollama_url,
                model=self.llm_model,
                fallback_model=self.fallback_llm,
                cpu_only=use_cpu,
            )
            ok, info = auditor.check_available()
            if not ok:
                limitations.append(
                    f"Ollama Deep Scan unavailable ({info}). Completed with deterministic static analysis only."
                )
            else:
                active_llm = info
                ollama_used = True
                for fname, lang, content in valid_sources:
                    llm_fnds, notes_map, err = auditor.analyze_code(
                        filename=fname,
                        language=lang,
                        content=content,
                        static_findings=per_file_static.get(fname, []),
                        rag_refs=per_file_rag.get(fname, [])[:3],
                    )
                    if err:
                        limitations.append(f"`{fname}`: {err}")
                    # Attach non-destructive LLM explanation/remediation refinements to static findings
                    for fnd in per_file_static.get(fname, []):
                        note = notes_map.get(fnd.finding_id)
                        if note:
                            if note.get("enhanced_explanation"):
                                fnd.explanation = f"{fnd.explanation} (AI context: {note['enhanced_explanation']})"
                            if note.get("enhanced_remediation"):
                                fnd.remediation = f"{fnd.remediation} (AI suggestion: {note['enhanced_remediation']})"
                            fnd.detector = "hybrid"
                    # Attach RAG refs to LLM findings too
                    for lf in llm_fnds:
                        lf.rag_references = per_file_rag.get(fname, [])[:2]
                    all_findings.extend(llm_fnds)
        elif scan_mode == "fast":
            limitations.append(
                "Fast Scan runs deterministic AST/static analysis + RAG guidance without LLM inference. "
                "Switch to Deep Scan to add local Ollama contextual analysis."
            )

        # Stage 5: Independent Verification & Deduplication
        verified_findings, rejected_findings = self.verifier.verify_all(
            findings=all_findings,
            sources_by_name=sources_by_name,
            injection_alerts=all_pi_alerts,
        )

        # Always document static analysis scope honestly
        limitations.append(
            "Static analysis does not execute analyzed code and cannot prove runtime exploitability; "
            "review all Potential/Uncertain findings in application context."
        )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        summary = build_summary(
            files_scanned=files_scanned,
            findings=verified_findings,
            rejected_count=len(rejected_findings),
            pi_alerts_count=len(all_pi_alerts),
        )

        return AuditReport(
            scan_id=scan_id,
            created_at_utc=created_at,
            scan_mode=scan_mode,
            languages=sorted(languages_seen),
            files_scanned=files_scanned,
            llm_model=active_llm,
            ollama_used=ollama_used,
            rag_used=rag_used,
            duration_ms=elapsed_ms,
            summary=summary,
            findings=verified_findings,
            rejected_findings=rejected_findings,
            prompt_injection_alerts=all_pi_alerts,
            parsed_contexts=parsed_contexts,
            limitations=limitations,
            errors=errors,
        )

    def scan_path(self, target: Path, mode: str = "fast", cpu_only: bool | None = None) -> AuditReport:
        sources, load_errors = load_source_paths(target)
        report = self.scan_sources(sources, mode=mode, cpu_only=cpu_only)
        report.errors = load_errors + report.errors
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description="SecScript Security Auditor — Static + RAG + Ollama Code Scanner")
    parser.add_argument("target", type=Path, help="Source file or directory to scan")
    parser.add_argument("--mode", choices=("fast", "deep"), default="fast", help="fast (deterministic+RAG) or deep (+Ollama)")
    parser.add_argument("--cpu-only", action="store_true", help="Force CPU-only inference in Ollama (num_gpu=0)")
    parser.add_argument("--no-rag", action="store_true", help="Disable local RAG retrieval")
    parser.add_argument("--model", default=DEFAULT_CONFIG.llm_model, help="Ollama model for Deep Scan")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to save JSON report")
    parser.add_argument("--md-out", type=Path, default=None, help="Optional path to save Markdown report")
    args = parser.parse_args()

    pipeline = SecurityAuditPipeline(
        llm_model=args.model,
        cpu_only=args.cpu_only,
        enable_rag=not args.no_rag,
    )
    try:
        report = pipeline.scan_path(args.target, mode=args.mode, cpu_only=args.cpu_only)
    except Exception as exc:
        print(f"[ERROR] Audit failed: {exc}", file=sys.stderr)
        return 1

    md_text = report_to_markdown(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(report_to_json(report), encoding="utf-8")
        print(f"[OK] Saved JSON report: {args.json_out}")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md_text, encoding="utf-8")
        print(f"[OK] Saved Markdown report: {args.md_out}")

    if not args.json_out and not args.md_out:
        print(md_text)
    else:
        s = report.summary
        print(
            f"[SUMMARY] scan_id={report.scan_id} | risk={s['overall_risk']} | "
            f"findings={s['total_findings']} | rejected={s['rejected_findings_count']} | "
            f"pi_alerts={s['prompt_injection_alerts_count']} | time={report.duration_ms:.1f}ms"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
