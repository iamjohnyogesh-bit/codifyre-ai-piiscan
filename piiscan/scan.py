"""Walk a directory and collect personal data findings without keeping the values."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .patterns import Detector, Finding, detectors_for

DEFAULT_EXTENSIONS: Tuple[str, ...] = (
    ".txt", ".csv", ".tsv", ".json", ".jsonl", ".md", ".log", ".xml",
    ".html", ".htm", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".sql", ".py",
)

SKIP_DIRECTORIES = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".mypy_cache", ".pytest_cache"}

BINARY_SNIFF = 4096


class ScanError(ValueError):
    """The path could not be scanned."""


@dataclass
class FileFindings:
    """What was found in one file."""

    path: str
    findings: List[Finding] = field(default_factory=list)
    skipped: Optional[str] = None
    bytes_read: int = 0


@dataclass
class ScanResult:
    """The whole run."""

    root: str
    files: List[FileFindings] = field(default_factory=list)
    kinds: Tuple[str, ...] = ()

    @property
    def scanned(self) -> int:
        return sum(1 for item in self.files if item.skipped is None)

    @property
    def skipped(self) -> int:
        return sum(1 for item in self.files if item.skipped is not None)

    @property
    def hits(self) -> List[FileFindings]:
        return [item for item in self.files if item.findings]

    @property
    def total_findings(self) -> int:
        return sum(len(item.findings) for item in self.files)

    def by_kind(self) -> Dict[str, int]:
        tally = {kind: 0 for kind in self.kinds}
        for item in self.files:
            for finding in item.findings:
                tally[finding.kind] = tally.get(finding.kind, 0) + 1
        return tally

    def to_dict(self) -> Dict[str, object]:
        return {
            "root": self.root,
            "files_scanned": self.scanned,
            "files_skipped": self.skipped,
            "files_with_findings": len(self.hits),
            "total_findings": self.total_findings,
            "by_kind": self.by_kind(),
            "files": [
                {
                    "path": item.path,
                    "skipped": item.skipped,
                    "findings": [
                        {"kind": finding.kind, "line": finding.line, "column": finding.column, "masked": finding.masked}
                        for finding in item.findings
                    ],
                }
                for item in self.files
                if item.findings or item.skipped
            ],
        }


def normalise_extensions(values: Optional[Iterable[str]]) -> Tuple[str, ...]:
    if not values:
        return DEFAULT_EXTENSIONS
    cleaned: List[str] = []
    for value in values:
        item = value.strip().lower()
        if not item:
            continue
        if not item.startswith("."):
            item = "." + item
        if item not in cleaned:
            cleaned.append(item)
    return tuple(cleaned) or DEFAULT_EXTENSIONS


def iter_files(root: Path, extensions: Sequence[str], exclude: Sequence[str] = ()) -> Iterator[Path]:
    """Every candidate file under root, skipping build and VCS directories."""

    excluded = {pattern.strip() for pattern in exclude if pattern.strip()}
    if root.is_file():
        yield root
        return
    for current, directories, names in os.walk(root):
        directories[:] = sorted(
            name for name in directories
            if name not in SKIP_DIRECTORIES and not _excluded(name, excluded)
        )
        for name in sorted(names):
            path = Path(current) / name
            if path.suffix.lower() not in extensions:
                continue
            if _excluded(str(path.relative_to(root)), excluded) or _excluded(name, excluded):
                continue
            yield path


def _excluded(value: str, patterns: Iterable[str]) -> bool:
    from fnmatch import fnmatch

    return any(fnmatch(value, pattern) for pattern in patterns)


def scan_file(path: Path, detectors: Sequence[Detector], max_bytes: int = 2_000_000) -> FileFindings:
    """Read one file and collect masked findings with line numbers."""

    display = str(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        return FileFindings(path=display, skipped=f"unreadable: {exc.strerror or exc}")
    if size == 0:
        return FileFindings(path=display, skipped="empty", bytes_read=0)
    if size > max_bytes:
        return FileFindings(path=display, skipped=f"larger than {max_bytes} bytes", bytes_read=0)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        return FileFindings(path=display, skipped=f"unreadable: {exc.strerror or exc}")
    if b"\x00" in raw[:BINARY_SNIFF]:
        return FileFindings(path=display, skipped="binary", bytes_read=0)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="replace")

    findings: List[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for detector in detectors:
            for start, _end, masked in detector.matches(line):
                findings.append(Finding(kind=detector.kind, line=number, column=start + 1, masked=masked))
    findings.sort(key=lambda finding: (finding.line, finding.column))
    return FileFindings(path=display, findings=findings, bytes_read=len(raw))


def scan_path(
    target: str,
    kinds: Optional[Iterable[str]] = None,
    extensions: Optional[Iterable[str]] = None,
    exclude: Sequence[str] = (),
    max_bytes: int = 2_000_000,
) -> ScanResult:
    """Scan a file or a directory tree."""

    root = Path(target)
    if not root.exists():
        raise ScanError(f"{target}: no such file or directory")
    if max_bytes <= 0:
        raise ScanError("max_bytes must be positive")
    detectors = detectors_for(kinds)
    result = ScanResult(root=str(root), kinds=tuple(detector.kind for detector in detectors))
    for path in iter_files(root, normalise_extensions(extensions), exclude):
        result.files.append(scan_file(path, detectors, max_bytes=max_bytes))
    return result
