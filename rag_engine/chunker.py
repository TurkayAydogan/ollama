"""
Heading-aware and slide-aware semantic Markdown chunker.

Preserves hierarchical heading breadcrumbs (Document > Section > Slide/Subsection)
inside every chunk so small CPU models retain full provenance and topic context.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .security import normalize_text, sanitize_context_chunk

HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$")


@dataclass
class Chunk:
    chunk_id: str
    source_file: str
    doc_title: str
    section: str
    subsection: str
    text: str
    char_count: int

    def to_dict(self) -> dict:
        return asdict(self)


def _split_large_block(body: str, max_chars: int, overlap_chars: int) -> list[str]:
    """Split an oversized section cleanly on paragraph/line boundaries with overlap."""
    if len(body) <= max_chars:
        return [body.strip()]

    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()]
    parts: list[str] = []
    current = ""

    for para in paragraphs:
        if len(para) > max_chars:
            # Flush current buffer first
            if current:
                parts.append(current.strip())
                current = ""
            # Hard-split very long paragraph/code block on newline or space
            start = 0
            while start < len(para):
                end = min(start + max_chars, len(para))
                if end < len(para):
                    nl = para.rfind("\n", start + max_chars // 2, end)
                    if nl != -1:
                        end = nl
                parts.append(para[start:end].strip())
                if end >= len(para):
                    break
                start = max(end - overlap_chars, start + 1)
            continue

        candidate = f"{current}\n\n{para}" if current else para
        if len(candidate) <= max_chars:
            current = candidate
        else:
            if current:
                parts.append(current.strip())
            tail = current[-overlap_chars:].strip() if current and overlap_chars > 0 else ""
            current = f"{tail}\n\n{para}".strip() if tail and len(tail) + len(para) + 2 <= max_chars else para

    if current.strip():
        parts.append(current.strip())
    return parts


def chunk_markdown_file(
    file_path: Path,
    target_chars: int = 1100,
    max_chars: int = 1500,
    overlap_chars: int = 180,
) -> list[Chunk]:
    """Parse a Markdown knowledge-base file into provenance-enriched semantic chunks."""
    raw = normalize_text(file_path.read_text(encoding="utf-8"))
    lines = raw.split("\n")

    doc_title = file_path.stem
    section = "Overview"
    subsection = ""

    # Group lines into semantic units bounded by H2 / H3 headings
    units: list[tuple[str, str, str, str]] = []
    buf: list[str] = []
    in_code_fence = False

    def flush() -> None:
        text = "\n".join(buf).strip()
        if text and len(text) >= 40:
            units.append((doc_title, section, subsection, text))
        buf.clear()

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            buf.append(line)
            continue

        if not in_code_fence:
            m = HEADING_RE.match(line)
            if m:
                level = len(m.group(1))
                heading_text = m.group(2).strip()
                if level == 1:
                    flush()
                    doc_title = heading_text
                    section = "Overview"
                    subsection = ""
                    continue
                elif level == 2:
                    flush()
                    section = heading_text
                    subsection = ""
                    continue
                elif level == 3:
                    flush()
                    subsection = heading_text
                    continue
        buf.append(line)
    flush()

    # Merge tiny consecutive slide units under the same section up to target_chars
    merged: list[tuple[str, str, str, str]] = []
    for d_title, sec, sub, body in units:
        labeled_body = f"### {sub}\n{body}" if sub else body
        if (
            merged
            and merged[-1][1] == sec
            and len(merged[-1][3]) + len(labeled_body) + 2 <= target_chars
        ):
            prev_d, prev_sec, prev_sub, prev_body = merged[-1]
            combined_sub = f"{prev_sub} | {sub}".strip(" |") if sub and sub != prev_sub else prev_sub
            merged[-1] = (prev_d, prev_sec, combined_sub, f"{prev_body}\n\n{labeled_body}")
        else:
            merged.append((d_title, sec, sub, labeled_body))

    # Build final chunks with explicit provenance header
    chunks: list[Chunk] = []
    seq = 1
    for d_title, sec, sub, body in merged:
        header = f"[Document: {d_title} | Section: {sec}" + (f" | Topic: {sub}]" if sub else "]")
        for piece in _split_large_block(body, max_chars=max_chars, overlap_chars=overlap_chars):
            safe_text = sanitize_context_chunk(f"{header}\n{piece}")
            chunks.append(
                Chunk(
                    chunk_id=f"{file_path.stem}#{seq:03d}",
                    source_file=file_path.name,
                    doc_title=d_title,
                    section=sec,
                    subsection=sub,
                    text=safe_text,
                    char_count=len(safe_text),
                )
            )
            seq += 1

    return chunks
