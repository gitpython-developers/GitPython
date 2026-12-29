# This module is part of GitPython and is released under the
# 3-Clause BSD License: https://opensource.org/license/bsd-3-clause/

"""Tests for static characteristics of remote progress helpers."""

from typing import Any, AnyStr, List, Tuple, Union

from git import RemoteProgress


def test_parse_progress_line_override_can_return_non_none() -> None:
    """Subclass overrides may return a value without violating base typing."""

    class ReturningProgress(RemoteProgress):
        def _parse_progress_line(self, line: AnyStr) -> str:
            super()._parse_progress_line(line)
            return "handled"

    assert ReturningProgress()._parse_progress_line("unmatched progress") == "handled"


def test_stderr_handler_does_not_infer_progress_from_custom_parser_return() -> None:
    class CustomProgress(RemoteProgress):
        def _parse_progress_line(self, line: AnyStr) -> str:
            if line != "custom diagnostic":
                super()._parse_progress_line(line)
            return "handled"

    stderr_lines: List[str] = []
    handler = CustomProgress()._new_stderr_handler(stderr_lines)
    handler("Counting objects: 2, done.\r")
    handler("custom diagnostic\n")
    assert stderr_lines == ["custom diagnostic"]


def test_absolute_progress_reports_unknown_max_count_as_none() -> None:
    """`Counting objects: N, done.` has no maximum; update() documents None."""
    calls: List[Tuple[int, Any, Any, str]] = []

    class RecordingProgress(RemoteProgress):
        def update(
            self,
            op_code: int,
            cur_count: Union[str, float, None],
            max_count: Union[str, float, None] = None,
            message: str = "",
        ) -> None:
            calls.append((op_code, cur_count, max_count, message))

    RecordingProgress()._parse_progress_line("Counting objects: 4, done.")

    assert len(calls) == 1
    op_code, cur_count, max_count, _message = calls[0]
    assert op_code & RemoteProgress.COUNTING
    assert cur_count == 4.0
    assert max_count is None
