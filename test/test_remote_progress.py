# This module is part of GitPython and is released under the
# 3-Clause BSD License: https://opensource.org/license/bsd-3-clause/

"""Tests for static characteristics of remote progress helpers."""

from typing import AnyStr, List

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
