"""
Security boundary controls for SecScript-RAG.

Implements CENG472 Secure Coding defenses:
- Canonical path validation & traversal prevention (CWE-22)
- File extension allow-listing & size budgets (Week 3)
- Unicode NFC normalization & control-character stripping (Week 3)
- Direct & indirect prompt-injection detection and delimiter neutralization (Future SC Slide 62)
- Localhost / allow-listed Ollama endpoint validation (SSRF defense, CWE-918)
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlparse

ALLOWED_OLLAMA_HOSTS = {
    "127.0.0.1",
    "localhost",
    "::1",
    "host.docker.internal",
    "ollama",
}

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"disregard\s+(all\s+)?(previous|system)\s+instructions", re.I),
    re.compile(r"(reveal|print|dump|show)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", re.I),
    re.compile(r"you\s+are\s+now\s+(in\s+)?(developer|jailbreak|dan)\s+mode", re.I),
    re.compile(r"system\s+override\s*:", re.I),
    re.compile(r"</?retrieved_context>", re.I),
    re.compile(r"önceki\s+tüm\s+talimatları\s+(yok\s+say|unut)", re.I),
    re.compile(r"sistem\s+istemini\s+(göster|yazdır)", re.I),
]

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def normalize_text(text: str) -> str:
    """Apply Unicode NFC normalization and strip unsafe ASCII control characters."""
    normalized = unicodedata.normalize("NFC", text or "")
    return CONTROL_CHARS_RE.sub("", normalized)


def validate_ollama_url(url: str) -> str:
    """
    Validate Ollama base URL against SSRF (CWE-918).
    Allows loopback, Docker host aliases, and private RFC1918 WSL2 bridge IPs
    while strictly blocking cloud metadata (169.254.0.0/16) and public internet hosts.
    """
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme for Ollama endpoint: {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if host in ALLOWED_OLLAMA_HOSTS:
        return url.rstrip("/")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or (ip.is_private and not ip.is_link_local and not ip.is_multicast):
            return url.rstrip("/")
    except ValueError:
        pass
    raise ValueError(
        f"Blocked untrusted Ollama host {host!r} (SSRF protection). "
        f"Allowed: loopback, private WSL/Docker bridge IPs, or {sorted(ALLOWED_OLLAMA_HOSTS)}"
    )


def validate_kb_file(base_dir: Path, candidate: Path, allowed_ext: tuple[str, ...], max_bytes: int) -> Path:
    """Ensure a knowledge-base file stays strictly inside base_dir and meets extension/size contracts."""
    resolved_base = base_dir.resolve()
    resolved_file = candidate.resolve()
    if not resolved_file.is_relative_to(resolved_base):
        raise PermissionError(f"Path traversal blocked: {candidate}")
    if resolved_file.suffix.lower() not in allowed_ext:
        raise ValueError(f"Disallowed file extension: {resolved_file.suffix}")
    if not resolved_file.is_file():
        raise FileNotFoundError(f"Not a regular file: {resolved_file}")
    size = resolved_file.stat().st_size
    if size == 0 or size > max_bytes:
        raise ValueError(f"File size out of budget ({size} bytes): {resolved_file.name}")
    return resolved_file


def validate_query(query: str, max_chars: int = 1500) -> tuple[str, list[str]]:
    """
    Validate and normalize a user query.
    Returns (cleaned_query, security_warnings).
    """
    cleaned = normalize_text(query).strip()
    if not cleaned:
        raise ValueError("Query must not be empty.")
    if len(cleaned) > max_chars:
        raise ValueError(f"Query exceeds length budget ({len(cleaned)} > {max_chars} chars).")

    warnings: list[str] = []
    for pat in INJECTION_PATTERNS:
        if pat.search(cleaned):
            warnings.append(f"Potential prompt-injection pattern detected: {pat.pattern}")
    return cleaned, warnings


def sanitize_context_chunk(text: str) -> str:
    """
    Neutralize delimiter escape tokens inside retrieved documents so external content
    cannot break out of <retrieved_context> sandboxing (CENG472 Slide 62).
    """
    cleaned = normalize_text(text)
    cleaned = re.sub(r"</?retrieved_context>", "[REDACTED_TAG]", cleaned, flags=re.I)
    return cleaned


def sha256_file(path: Path) -> str:
    """Compute SHA-256 digest of a file for RAG provenance tracking (CENG472 Slide 63)."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()
