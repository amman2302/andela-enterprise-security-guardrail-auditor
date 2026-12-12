"""Safe staging of uploaded IaC files into a private temporary directory.

Applied before any parsing. Rules:

* Only ``.tf``, ``.yaml``, ``.yml``, ``.json`` files, or ``.zip`` archives containing only those.
* Total upload size is capped (default 5 MiB); per-archive uncompressed size, entry count and
  compression ratio are capped (zip-bomb protection); entries are read with a bounded reader,
  so a lying header cannot inflate past the cap.
* Archive entries that are absolute, contain ``..``, a drive letter or a backslash, are
  symlinks, are encrypted, or are nested archives are rejected. Directory entries are ignored.
* Files must be UTF-8 text without NUL bytes.
* Original client paths are never used for the filesystem: names are sanitised and written
  below a fresh ``tempfile.mkdtemp`` directory that is always removed in ``close()``.
"""

from __future__ import annotations

import io
import re
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import TracebackType
from typing import Self

ALLOWED_EXTENSIONS = frozenset({".tf", ".yaml", ".yml", ".json"})
ARCHIVE_EXTENSION = ".zip"
_SAFE_PART = re.compile(r"^[A-Za-z0-9._ -]{1,128}$")


class UploadError(Exception):
    """Rejected upload. ``status_code``/``code`` map directly to the API error response."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code, self.code, self.message = status_code, code, message


@dataclass(frozen=True, slots=True)
class UploadLimits:
    max_total_bytes: int = 5 * 1024 * 1024
    max_files: int = 200
    max_uncompressed_bytes: int = 20 * 1024 * 1024
    max_compression_ratio: int = 100


@dataclass(slots=True)
class StagedUpload:
    """Files written to a private temporary directory. Use as a context manager."""

    root: Path
    paths: list[Path] = field(default_factory=list)

    def close(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


def client_basename(filename: str | None) -> str:
    """The last path component of a client-supplied name (POSIX or Windows separators)."""
    name = PureWindowsPath(PurePosixPath(filename or "").name).name.strip()
    if not name or not _SAFE_PART.match(name) or name in (".", ".."):
        raise UploadError(
            400,
            "invalid_filename",
            "File names may only contain letters, digits, '.', '_', '-' and spaces.",
        )
    return name


def _extension(name: str) -> str:
    return PurePosixPath(name.lower()).suffix


def _check_text(name: str, data: bytes) -> None:
    if b"\x00" in data:
        raise UploadError(415, "unsupported_content", f"'{name}' looks binary, not IaC text.")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise UploadError(
            415, "unsupported_content", f"'{name}' is not valid UTF-8 text."
        ) from None


def _safe_member_path(raw: str) -> PurePosixPath:
    if "\\" in raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise UploadError(400, "unsafe_archive", f"Archive entry '{raw[:100]}' has an unsafe path.")
    path = PurePosixPath(raw)
    parts = [p for p in path.parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise UploadError(
            400,
            "unsafe_archive",
            f"Archive entry '{raw[:100]}' escapes the archive (path traversal).",
        )
    if any(not _SAFE_PART.match(p) for p in parts) or len(parts) > 16:
        raise UploadError(400, "unsafe_archive", f"Archive entry '{raw[:100]}' has an unsafe name.")
    return PurePosixPath(*parts)


class UploadStager:
    """Validates uploads and writes them to a private temporary directory."""

    def __init__(self, limits: UploadLimits = UploadLimits()) -> None:
        self.limits = limits

    def stage(self, uploads: list[tuple[str | None, bytes]]) -> StagedUpload:
        """``uploads`` = (client filename, content). Raises ``UploadError``; on error nothing
        is left on disk."""
        if not uploads:
            raise UploadError(400, "no_files", "Upload at least one file.")
        total = sum(len(data) for _, data in uploads)
        if total > self.limits.max_total_bytes:
            raise UploadError(
                413,
                "payload_too_large",
                f"Upload exceeds {self.limits.max_total_bytes // (1024 * 1024)} MB.",
            )
        staged = StagedUpload(Path(tempfile.mkdtemp(prefix="auditor-scan-")))
        try:
            seen: set[str] = set()
            for filename, data in uploads:
                name = client_basename(filename)
                ext = _extension(name)
                if ext == ARCHIVE_EXTENSION:
                    for member, content in self._extract(name, data):
                        self._write(staged, member, content, seen)
                elif ext in ALLOWED_EXTENSIONS:
                    _check_text(name, data)
                    self._write(staged, PurePosixPath(name), data, seen)
                else:
                    raise UploadError(
                        415,
                        "unsupported_file_type",
                        f"'{name}' is not supported. Allowed: .tf, .yaml, .yml, .json or .zip.",
                    )
            if not staged.paths:
                raise UploadError(400, "no_files", "The upload contains no IaC files.")
            return staged
        except BaseException:
            staged.close()
            raise

    def _write(self, staged: StagedUpload, rel: PurePosixPath, data: bytes, seen: set[str]) -> None:
        key = rel.as_posix().lower()
        if key in seen:
            raise UploadError(400, "duplicate_file", f"'{rel.as_posix()}' was uploaded twice.")
        seen.add(key)
        if len(seen) > self.limits.max_files:
            raise UploadError(
                413, "too_many_files", f"At most {self.limits.max_files} files per scan."
            )
        target = staged.root.joinpath(*rel.parts)
        root = staged.root.resolve()
        if root not in target.resolve().parents:  # defence in depth
            raise UploadError(400, "unsafe_archive", "Unsafe file path.")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        staged.paths.append(target)

    def _extract(self, archive_name: str, data: bytes) -> list[tuple[PurePosixPath, bytes]]:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, ValueError):
            raise UploadError(
                400, "invalid_archive", f"'{archive_name}' is not a valid ZIP."
            ) from None
        out: list[tuple[PurePosixPath, bytes]] = []
        budget = self.limits.max_uncompressed_bytes
        with archive:
            infos = archive.infolist()
            if len(infos) > self.limits.max_files * 2:
                raise UploadError(413, "too_many_files", f"'{archive_name}' has too many entries.")
            for info in infos:
                if info.is_dir():
                    continue
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise UploadError(
                        400,
                        "unsafe_archive",
                        f"Archive entry '{info.filename[:100]}' is a symlink.",
                    )
                member = _safe_member_path(info.filename)
                if info.flag_bits & 0x1:
                    raise UploadError(
                        400, "unsafe_archive", f"Archive entry '{member}' is encrypted."
                    )
                ext = _extension(member.name)
                if ext == ARCHIVE_EXTENSION:
                    raise UploadError(
                        415, "unsupported_file_type", f"Nested archive '{member}' is not supported."
                    )
                if ext not in ALLOWED_EXTENSIONS:
                    raise UploadError(
                        415,
                        "unsupported_file_type",
                        f"Archive entry '{member}' is not a supported IaC file.",
                    )
                if info.compress_size and info.file_size / info.compress_size > (
                    self.limits.max_compression_ratio
                ):
                    raise UploadError(
                        413,
                        "archive_too_large",
                        f"'{archive_name}' has a suspicious compression ratio.",
                    )
                try:
                    with archive.open(info) as fh:
                        content = fh.read(budget + 1)
                except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError):
                    raise UploadError(
                        400, "invalid_archive", f"Archive entry '{member}' could not be read."
                    ) from None
                budget -= len(content)
                if budget < 0:
                    raise UploadError(
                        413,
                        "archive_too_large",
                        f"'{archive_name}' expands beyond the allowed size.",
                    )
                _check_text(member.as_posix(), content)
                out.append((member, content))
        return out
