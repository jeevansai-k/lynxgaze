from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from lynxgaze.storage.artifacts import ArtifactStore


def test_put_is_content_addressed_and_idempotent(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    a = store.put(b"hello", "stdout", "text/plain")
    b = store.put(b"hello", "other-name")
    assert a.sha256 == b.sha256 == hashlib.sha256(b"hello").hexdigest()
    assert store.get(a.sha256) == b"hello"
    assert store.path_for(a.sha256).parent.parent.name == a.sha256[:2]
    assert store.delete(a.sha256)
    assert not store.exists(a.sha256)


@pytest.mark.parametrize("bad", ["../etc/passwd", "ab", "Z" * 64])
def test_rejects_non_hash_paths(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError):
        ArtifactStore(tmp_path).path_for(bad)
