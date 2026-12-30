"""
Core data models for SecScript Security Auditor (Team 17).

All structures are JSON-serializable so the CLI, evaluation suite, and Web UI
consume a single consistent contract.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

VALID_VERIFICATION_STATUSES = (
    "Evidence-supported",
    "Potential",
    "Uncertain",
    "Rejected",
)

SUPPORTED_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}

CWE_CATALOG: dict[str, tuple[str, str]] = {
    "CWE-89": ("SQL Injection", "CRITICAL"),
    "CWE-78": ("OS Command Injection", "CRITICAL"),
    "CWE-94": ("Code Injection / Dangerous Eval", "CRITICAL"),
    "CWE-502": ("Deserialization of Untrusted Data", "HIGH"),
    "CWE-22": ("Path Traversal", "HIGH"),
    "CWE-918": ("Server-Side Request Forgery (SSRF)", "HIGH"),
    "CWE-79": ("Cross-Site Scripting (XSS)", "HIGH"),
    "CWE-798": ("Use of Hard-coded Credentials", "HIGH"),
}


@dataclass
class SourceInput:
    """Untrusted user-supplied source file or code snippet."""

    filename: str
    content: str
    language: str | None = None


@dataclass
class ParsedContext:
    """Static structural summary extracted without executing analyzed code."""

    filename: str
    language: str
    line_count: int
    imports: list[str] = field(default_factory=list)
    functions: list[dict[str, Any]] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    syntax_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PromptInjectionAlert:
    """Detected attempt to manipulate the security analyzer via untrusted content."""

    file_name: str
    line: int
    location_type: str  # comment | docstring | string_literal | filename | rag_document
    snippet: str
    reason: str
    severity: str = "MEDIUM"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RAGReference:
    """Retrieved CWE/OWASP guidance snippet treated strictly as untrusted reference data."""

    source_file: str
    section: str
    chunk_id: str
    score: float
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """Structured security finding with line-level evidence and verification status."""

    finding_id: str
    file_name: str
    language: str
    title: str
    cwe_id: str
    cwe_name: str
    severity: str
    confidence: float
    line_start: int
    line_end: int
    evidence: str
    explanation: str
    attack_scenario: str
    remediation: str
    verification_status: str = "Potential"
    verification_notes: str = ""
    detector: str = "static_ast"
    source_var: str | None = None
    sink_call: str | None = None
    rag_references: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    """Complete structured security audit report."""

    scan_id: str
    created_at_utc: str
    scan_mode: str
    languages: list[str]
    files_scanned: list[str]
    llm_model: str | None
    ollama_used: bool
    rag_used: bool
    duration_ms: float
    summary: dict[str, Any]
    findings: list[Finding]
    rejected_findings: list[Finding] = field(default_factory=list)
    prompt_injection_alerts: list[PromptInjectionAlert] = field(default_factory=list)
    parsed_contexts: list[ParsedContext] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "created_at_utc": self.created_at_utc,
            "scan_mode": self.scan_mode,
            "languages": self.languages,
            "files_scanned": self.files_scanned,
            "llm_model": self.llm_model,
            "ollama_used": self.ollama_used,
            "rag_used": self.rag_used,
            "duration_ms": round(self.duration_ms, 2),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "rejected_findings": [f.to_dict() for f in self.rejected_findings],
            "prompt_injection_alerts": [a.to_dict() for a in self.prompt_injection_alerts],
            "parsed_contexts": [p.to_dict() for p in self.parsed_contexts],
            "limitations": self.limitations,
            "errors": self.errors,
        }
