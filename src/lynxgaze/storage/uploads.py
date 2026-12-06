"""Images uploaded through the dashboard, stored by content.

An upload is accepted only if its first bytes are a supported image format; it
is saved as ``<data_dir>/uploads/<sha256><ext>`` (read-only, written atomically)
and becomes the scan's image seed. Retention deletes it with the last scan that
uses it; uploads no scan refers to are swept after a day.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
from pathlib import Path

from lynxgaze.classify import detect_image_bytes

_EXTENSIONS = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/gif": ".gif",
    "image/tiff": ".tif",
    "image/webp": ".webp",
}
ORPHAN_MIN_AGE_SECONDS = 24 * 3600


class UploadError(ValueError):
    pass


def save_image(uploads_dir: Path, data: bytes) -> Path:
    media_type = detect_image_bytes(data[:16])
    if media_type is None:
        raise UploadError("the file is not a supported image (jpeg, png, gif, tiff, webp)")
    target = uploads_dir / f"{hashlib.sha256(data).hexdigest()}{_EXTENSIONS[media_type]}"
    if target.exists():
        return target
    uploads_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=uploads_dir, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        Path(tmp_name).chmod(0o440)
        Path(tmp_name).replace(target)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return target


def is_upload(path: Path, uploads_dir: Path) -> bool:
    try:
        return path.resolve().parent == uploads_dir.resolve()
    except OSError:
        return False


def sweep_orphans(uploads_dir: Path, referenced: set[str], *, now: float | None = None) -> int:
    """Delete uploads older than a day that no scan refers to."""
    if not uploads_dir.is_dir():
        return 0
    cutoff = (now if now is not None else time.time()) - ORPHAN_MIN_AGE_SECONDS
    removed = 0
    for path in uploads_dir.iterdir():
        if not path.is_file() or str(path.resolve()) in referenced:
            continue
        if path.stat().st_mtime <= cutoff:
            path.unlink(missing_ok=True)
            removed += 1
    return removed
