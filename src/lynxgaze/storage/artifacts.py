"""Content-addressed store for raw tool output.

Raw bytes are written once under ``<root>/<aa>/<bb>/<sha256>`` and never modified,
so a report can always point back to the exact evidence it was built from.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from lynxgaze.domain import RawArtifact


class ArtifactStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def path_for(self, sha256: str) -> Path:
        if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
            raise ValueError("invalid sha256")
        return self.root / sha256[:2] / sha256[2:4] / sha256

    def put(
        self, data: bytes, name: str, media_type: str = "application/octet-stream"
    ) -> RawArtifact:
        digest = hashlib.sha256(data).hexdigest()
        target = self.path_for(digest)
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                Path(tmp_name).chmod(0o440)
                Path(tmp_name).replace(target)
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
        return RawArtifact(name=name, sha256=digest, size=len(data), media_type=media_type)

    def get(self, sha256: str) -> bytes:
        return self.path_for(sha256).read_bytes()

    def exists(self, sha256: str) -> bool:
        return self.path_for(sha256).is_file()

    def delete(self, sha256: str) -> bool:
        path = self.path_for(sha256)
        if path.is_file():
            path.chmod(0o640)
            path.unlink()
            return True
        return False
