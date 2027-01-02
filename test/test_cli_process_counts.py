"""Count actual launches, including failures after spawn and persistent processes."""

import os.path as osp
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from git import Git, Repo, _backend
from git.exc import GitCommandError, GitCommandNotFound
from test.lib.fixtures import read_only_fixture


def process_count():
    return _backend.statistics().get(("Git.execute", "CLI process"), 0)


def test_process_count_tracks_success_failure_and_persistent_process():
    git = Git(read_only_fixture("empty.sh", "sha1", "files") / "repo")
    before = process_count()
    git.version()
    assert process_count() == before + 1
    with pytest.raises(GitCommandError):
        git.rev_parse("--verify", "HEAD")
    assert process_count() == before + 2
    process = git.version(as_process=True)
    process.proc.communicate()
    process.wait()
    assert process_count() == before + 3


def test_process_count_ignores_missing_executable_and_external_launch():
    tmp_path = read_only_fixture("empty.sh")
    before = process_count()
    with pytest.raises(GitCommandNotFound):
        Git(tmp_path).execute([str(tmp_path / "missing-git")])
    assert process_count() == before
    subprocess.run([Git.GIT_PYTHON_GIT_EXECUTABLE, "version"], check=True, capture_output=True)
    assert process_count() == before


@pytest.mark.skipif(_backend.name != "cli", reason="counts CLI repository discovery probes")
def test_repository_discovery_reuses_git_version_probe(monkeypatch):
    executable = shutil.which(Git.GIT_PYTHON_GIT_EXECUTABLE or Git.git_exec_name)
    assert executable is not None
    # Windows only caches minimum-version probes for absolute executables.
    monkeypatch.setattr(Git, "GIT_PYTHON_GIT_EXECUTABLE", osp.abspath(executable))
    monkeypatch.setattr(Git, "_version_check_cache", {})
    call_process = Git._call_process
    version_probes = 0

    def count_probe(git, method, *args, **kwargs):
        nonlocal version_probes
        if method == "version" and git.environment().get("GIT_DIR") is None:
            version_probes += 1
        return call_process(git, method, *args, **kwargs)

    monkeypatch.setattr(Git, "_call_process", count_probe)
    for scenario in ("hello", "nested"):
        with Repo(read_only_fixture("repo.sh", scenario) / "repo"):
            pass
    assert version_probes == 1


def test_worker_counts_are_combined_before_applying_ceilings(monkeypatch):
    from test import conftest

    controller = SimpleNamespace(getoption=lambda name: 3)
    conftest.pytest_configure(controller)
    for _ in range(2):
        worker = SimpleNamespace(getoption=controller.getoption, workeroutput={})
        conftest.pytest_configure(worker)
        worker._cli_process_phases["call"] = 2
        with monkeypatch.context() as patch:
            patch.setattr(conftest, "cli_processes", lambda start=worker._cli_process_start: start + 2)
            patch.setattr(_backend, "statistics", lambda: {("Repo.open", "native"): 1})
            conftest.pytest_sessionfinish(SimpleNamespace(config=worker), pytest.ExitCode.OK)
        node = SimpleNamespace(config=controller, workeroutput=worker.workeroutput)
        conftest.pytest_testnodedown(node, None)

    session = SimpleNamespace(config=controller, exitstatus=pytest.ExitCode.OK)
    conftest.pytest_sessionfinish(session, pytest.ExitCode.OK)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    assert len(controller._cli_process_failures) == 2
    assert controller._worker_operations["Repo.open", "native"] == 2


@pytest.mark.parametrize("limit,failed", [(3, False), (4, False), (2, True)])
@pytest.mark.parametrize("option", ["--max-cli-processes", "--max-cli-test-processes"])
def test_pytest_cli_ceiling_sets_exit_status(monkeypatch, option, limit, failed):
    from test import conftest

    config = SimpleNamespace(
        getoption=lambda name: limit if name == option else None,
        _cli_process_start=2,
        _worker_cli_processes=0,
        _cli_process_phases={"call": 3},
    )
    session = SimpleNamespace(config=config, exitstatus=pytest.ExitCode.OK)
    with monkeypatch.context() as patch:
        patch.setattr(conftest, "cli_processes", lambda: 5)
        conftest.pytest_sessionfinish(session, pytest.ExitCode.OK)
    assert bool(config._cli_process_failures) is failed
    assert session.exitstatus == (pytest.ExitCode.TESTS_FAILED if failed else pytest.ExitCode.OK)
