# This module is part of GitPython and is released under the
# 3-Clause BSD License: https://opensource.org/license/bsd-3-clause/

"""Tests for the blob filter."""

from inspect import getattr_static
from pathlib import Path
from typing import Sequence, Tuple

import pytest

from git.index.typ import BlobFilter, StageType
from git.objects import Blob
from git.types import PathLike


@pytest.mark.parametrize(
    "paths, path, expected_result",
    [
        ((Path("foo"),), Path("foo"), True),
        ((Path("foo"),), Path("foo/bar"), True),
        ((Path("foo/bar"),), Path("foo"), False),
        ((Path("foo"), Path("bar")), Path("foo"), True),
        ((), "foo", False),
        ((".",), "foo/bar", True),
        (("foo",), "foobar/file", False),
        (("Foo",), "foo/file", False),
        (("foo/bar", "foo"), "foo/baz", True),
        (("foo", "foo/bar"), "foo/baz", True),
    ],
)
def test_blob_filter(paths: Sequence[PathLike], path: PathLike, expected_result: bool) -> None:
    """Test the blob filter."""
    blob_filter = BlobFilter(paths)

    binsha = b"a" * 20
    stage_type: StageType = 0
    blob: Blob = Blob(repo=None, binsha=binsha, path=path)  # type: ignore[arg-type]
    stage_blob: Tuple[StageType, Blob] = (stage_type, blob)

    result = blob_filter(stage_blob)

    assert result == expected_result


def test_blob_filter_reuses_tuple_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Matching a batch of blobs should not rescan all immutable paths per blob."""
    paths = tuple(Path(f"dir{i}") for i in range(32))
    blob = Blob(repo=None, binsha=b"a" * 20, path="other/file")  # type: ignore[arg-type]
    parts = getattr_static(Path, "parts")
    reads = 0

    def counted_parts(path: Path) -> Tuple[str, ...]:
        nonlocal reads
        reads += 1
        return parts.__get__(path)

    monkeypatch.setattr(Path, "parts", property(counted_parts))
    blob_filter = BlobFilter(paths)
    for _ in range(32):
        assert not blob_filter((0, blob))
    assert reads <= len(paths) + 32


def test_blob_filter_changed_paths() -> None:
    blob = Blob(repo=None, binsha=b"a" * 20, path="dir/file")  # type: ignore[arg-type]
    paths = ["other"]
    blob_filter = BlobFilter(("dir",))
    assert blob_filter((0, blob))
    blob_filter.paths = paths
    assert not blob_filter((0, blob))
    paths.append("dir")
    assert blob_filter((0, blob))
