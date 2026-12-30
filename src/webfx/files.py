"""Input and output files: safe reads, hashes and writes that never touch evidence."""

from __future__ import annotations

import gzip
import hashlib
import math
import zlib
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

# Raised when gzip data is cut off or damaged part of the way through.
GZIP_ERRORS = (EOFError, zlib.error, gzip.BadGzipFile)


def is_gzip(path: Path) -> bool:
    """Trust the content, not the name. Copied evidence often loses its .gz suffix."""
    with path.open("rb") as stream:
        return stream.read(2) == b"\x1f\x8b"


def read_text(path: Path) -> str:
    if is_gzip(path):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            return f.read()
    return path.read_text(encoding="utf-8", errors="replace")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class InputRecord:
    """Hash evidence before parsing, then check that nobody wrote to it meanwhile."""

    def __init__(self, role: str, path: Path) -> None:
        self.path = path
        self.before = self._state()
        self.data: dict[str, Any] = {
            "role": role, "file": str(path), "size_bytes": self.before[0],
            "sha256": sha256_file(path), "changed_during_analysis": False,
        }

    def _state(self) -> tuple[int, int, int]:
        info = self.path.stat()
        return info.st_size, info.st_mtime_ns, info.st_ino

    def finish(self) -> dict[str, Any]:
        self.data["changed_during_analysis"] = self._state() != self.before
        return self.data


def check_outputs(inputs: list[Path], outputs: list[Path], force: bool) -> None:
    """Validate all destinations before writing any part of a run."""
    seen: list[Path] = []
    for dest in outputs:
        if dest.is_symlink():
            raise ValueError(f"Refusing symbolic link as output: {dest}")
        if dest.exists():
            if not dest.is_file():
                raise ValueError(f"Output must be a regular file: {dest}")
            for source in inputs:
                # Compare filesystem identities, including hard links and aliases.
                if dest.samefile(source):
                    raise ValueError(f"Output {dest} refers to input evidence {source}")
            if any(dest.samefile(other) for other in seen):
                raise ValueError(f"Output files refer to the same file: {dest}")
            seen.append(dest)
            if not force:
                raise ValueError(f"Output already exists: {dest} (use --force to overwrite)")


def write_output(dest: Path, text: str, force: bool) -> None:
    """Never truncate an existing inode. Replace only the destination entry."""
    if not force:
        with dest.open("x", encoding="utf-8") as stream:
            stream.write(text)
        return

    # Stay on the same filesystem so replacement is atomic for this file.
    temp = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=dest.parent, delete=False
        ) as stream:
            temp = Path(stream.name)
            stream.write(text)
        temp.replace(dest)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def finite(token):
    value = float(token)
    if not math.isfinite(value):
        invalid_number(token)
    return value


def invalid_number(token):
    raise ValueError(f"Non-finite JSON value: {token}")
