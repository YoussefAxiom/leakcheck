"""Walk a repository, skip what should be skipped, and collect findings."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from .rules import Finding, scan_line

# Directories never worth scanning.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "env",
    "dist", "build", "target", ".next", ".mypy_cache", ".pytest_cache", ".cache",
    "vendor", "site-packages",
}

# Extensions that are binary or generated; a text scan of them is noise.
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar",
    ".whl", ".so", ".dylib", ".dll", ".exe", ".class", ".pyc", ".woff", ".woff2",
    ".ttf", ".mp4", ".mp3", ".wav", ".db", ".sqlite", ".lock",
}

MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass
class Allowlist:
    """Entries are either `path`, `path:rule`, or a fingerprint from a report."""

    entries: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path: Path | None) -> "Allowlist":
        if path is None or not path.exists():
            return cls()
        entries = set()
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            entries.add(line)
        return cls(entries)

    def allows(self, finding: Finding) -> bool:
        return (
            finding.fingerprint in self.entries
            or finding.path in self.entries
            or f"{finding.path}:{finding.rule_id}" in self.entries
        )


@dataclass
class ScanResult:
    findings: list[Finding]
    files_scanned: int
    files_skipped: int
    bytes_scanned: int

    @property
    def high(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "high"]


def iter_files(root: Path, exclude_globs: Iterable[str] = ()) -> Iterator[Path]:
    patterns = list(exclude_globs)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() in SKIP_SUFFIXES:
                continue
            relative = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(relative, pattern) for pattern in patterns):
                continue
            yield path


def scan_path(root: Path, allowlist: Allowlist, exclude_globs: Iterable[str] = (),
              max_file_bytes: int = MAX_FILE_BYTES) -> ScanResult:
    findings: list[Finding] = []
    scanned = skipped = 0
    total_bytes = 0

    for path in iter_files(root, exclude_globs):
        try:
            size = path.stat().st_size
        except OSError:
            skipped += 1
            continue
        if size > max_file_bytes:
            skipped += 1
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            skipped += 1  # binary or unreadable: not a text secret
            continue

        scanned += 1
        total_bytes += size
        relative = path.relative_to(root).as_posix()
        for number, line in enumerate(text.splitlines(), start=1):
            for finding in scan_line(line, relative, number):
                if not allowlist.allows(finding):
                    findings.append(finding)

    findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return ScanResult(findings, scanned, skipped, total_bytes)


def scan_staged(root: Path, allowlist: Allowlist) -> ScanResult:
    """Scan only the files staged in git, for use as a pre-commit hook."""
    import subprocess

    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        cwd=root, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "git diff failed")

    findings: list[Finding] = []
    scanned = 0
    total_bytes = 0
    for name in result.stdout.splitlines():
        path = root / name
        if not name or not path.is_file():
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        total_bytes += path.stat().st_size
        for number, line in enumerate(text.splitlines(), start=1):
            for finding in scan_line(line, name, number):
                if not allowlist.allows(finding):
                    findings.append(finding)

    findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return ScanResult(findings, scanned, 0, total_bytes)
