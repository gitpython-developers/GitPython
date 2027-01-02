# Copyright (C) 2008, 2009 Michael Trier (mtrier@gmail.com) and contributors
#
# This module is part of GitPython and is released under the
# 3-Clause BSD License: https://opensource.org/license/bsd-3-clause/

import contextlib
import gc
import inspect
import io
import logging
import os
import os.path as osp
import pickle
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock, skipUnless

import ddt

from git import Git, GitCommandError, GitCommandNotFound, Repo, _backend, cmd, refresh
from git.exc import UnsafeOptionError, UnsupportedOperation
from git.util import cwd, finalize_process
from test.lib import TestBase, fixture_path, with_rw_directory
from test.lib.fixtures import read_only_fixture, writable_fixture


@contextlib.contextmanager
def _patch_out_env(name):
    try:
        old_value = os.environ[name]
    except KeyError:
        old_value = None
    else:
        del os.environ[name]
    try:
        yield
    finally:
        if old_value is not None:
            os.environ[name] = old_value


@contextlib.contextmanager
def _rollback_refresh():
    old_git_executable = Git.GIT_PYTHON_GIT_EXECUTABLE

    if old_git_executable is None:
        raise RuntimeError("no executable string (need initial refresh before test)")

    try:
        yield old_git_executable  # Provide the old value for convenience.
    finally:
        # The cleanup refresh should always raise an exception if it fails, since if it
        # fails then previously discovered test results could be misleading and, more
        # importantly, subsequent tests may be unable to run or give misleading results.
        # So pre-set a non-None value, so that the cleanup will be a "second" refresh.
        # This covers cases where a test has set it to None to test a "first" refresh.
        Git.GIT_PYTHON_GIT_EXECUTABLE = Git.git_exec_name

        # Do the cleanup refresh. This sets Git.GIT_PYTHON_GIT_EXECUTABLE to old_value
        # in most cases. The reason to call it is to achieve other associated state
        # changes as well, which include updating attributes of the FetchInfo class.
        refresh()


@contextlib.contextmanager
def _fake_git(*version_info, write=False):
    args = ("git-command.sh", "version", ".".join(map(str, version_info)))
    filename = "fake-git.cmd" if sys.platform == "win32" else "fake-git"
    if write:
        with writable_fixture(*args) as temporary:
            yield str(temporary.path().resolve() / filename)
    else:
        yield str(read_only_fixture(*args) / filename)


def _rename_with_stem(path, new_stem):
    if sys.version_info >= (3, 9):
        path.rename(path.with_stem(new_stem))
    else:
        path.rename(path.with_name(new_stem + path.suffix))


@ddt.ddt
class TestGit(TestBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.git = Git(cls.rorepo.working_dir)

    def tearDown(self):
        gc.collect()

    def _assert_logged_for_popen(self, log_watcher, name, value):
        re_name = re.escape(name)
        re_value = re.escape(str(value))
        re_line = re.compile(rf"DEBUG:git.cmd:Popen\(.*\b{re_name}={re_value}[,)]")
        match_attempts = [re_line.match(message) for message in log_watcher.output]
        self.assertTrue(any(match_attempts), repr(log_watcher.output))

    @mock.patch.object(Git, "execute")
    def test_call_process_calls_execute(self, git):
        git.return_value = ""
        self.git.version()
        self.assertTrue(git.called)
        self.assertEqual(git.call_args, (([Git.GIT_PYTHON_GIT_EXECUTABLE, "version"],), {}))

    def test_call_unpack_args_unicode(self):
        args = Git._unpack_args("Unicode€™")
        mangled_value = "Unicode\u20ac\u2122"
        self.assertEqual(args, [mangled_value])

    def test_call_unpack_args(self):
        args = Git._unpack_args(["git", "log", "--", "Unicode€™"])
        mangled_value = "Unicode\u20ac\u2122"
        self.assertEqual(args, ["git", "log", "--", mangled_value])

    def test_call_unpack_pathlike_args(self):
        class CustomPath:
            def __fspath__(self):
                return "a path"

        self.assertEqual(Git._unpack_args(["--", [CustomPath()]]), ["--", "a path"])

    def test_it_raises_errors(self):
        self.assertRaises(GitCommandError, self.git.this_does_not_exist)

    def test_it_transforms_kwargs_into_git_command_arguments(self):
        self.assertEqual(["-s"], self.git.transform_kwargs(s=True))
        self.assertEqual(["-s", "5"], self.git.transform_kwargs(s=5))
        self.assertEqual([], self.git.transform_kwargs(s=None))

        self.assertEqual(["--max-count"], self.git.transform_kwargs(max_count=True))
        self.assertEqual(["--max-count=5"], self.git.transform_kwargs(max_count=5))
        self.assertEqual(["--max-count=0"], self.git.transform_kwargs(max_count=0))
        self.assertEqual([], self.git.transform_kwargs(max_count=None))

        # Multiple args are supported by using lists/tuples.
        self.assertEqual(
            ["-L", "1-3", "-L", "12-18"],
            self.git.transform_kwargs(L=("1-3", "12-18")),
        )
        self.assertEqual(["-C", "-C"], self.git.transform_kwargs(C=[True, True, None, False]))

        # Order is undefined.
        res = self.git.transform_kwargs(s=True, t=True)
        self.assertEqual({"-s", "-t"}, set(res))

    def test_check_unsafe_options_normalizes_kwargs(self):
        cases = [
            (["upload_pack"], ["--upload-pack"]),
            (["receive_pack"], ["--receive-pack"]),
            (["exec"], ["--exec"]),
            (["u"], ["-u"]),
            (["c"], ["-c"]),
            (["--upload-pack=/tmp/helper"], ["--upload-pack"]),
            (["--config core.filemode=false"], ["--config"]),
            (["--upl=/tmp/helper"], ["--upload-pack"]),
            (["conf"], ["--config"]),
            (["--out=/tmp/output"], ["--output"]),
        ]

        for options, unsafe_options in cases:
            with self.assertRaises(UnsafeOptionError):
                Git.check_unsafe_options(options=options, unsafe_options=unsafe_options)

    def test_check_unsafe_options_does_not_treat_short_options_as_abbreviations(self):
        unsafe_options = ["--upload-pack"]

        Git.check_unsafe_options(options=["-u", "u", "-upl"], unsafe_options=unsafe_options)
        with self.assertRaises(UnsafeOptionError):
            Git.check_unsafe_options(options=["--u"], unsafe_options=unsafe_options)

    def test_check_unsafe_options_does_not_treat_option_values_as_abbreviations(self):
        Git.check_unsafe_options(options=["--branch", "conf"], unsafe_options=["--config"])

    def test_check_unsafe_options_rejects_joined_unsafe_short_options(self):
        cases = [
            (["-utouch /tmp/pwn"], ["-u"]),
            (["-futouch /tmp/pwn"], ["-u"]),
            (["-qutouch${IFS}/tmp/pwn"], ["-u"]),
            (["-cprotocol.ext.allow=always"], ["-c"]),
            (["-vcprotocol.ext.allow=always"], ["-c"]),
        ]

        for options, unsafe_options in cases:
            with self.assertRaises(UnsafeOptionError):
                Git.check_unsafe_options(options=options, unsafe_options=unsafe_options)

    def test_check_unsafe_options_allows_attached_safe_short_option_values(self):
        unsafe_options = ["--upload-pack", "-u", "--config", "-c"]

        Git.check_unsafe_options(options=["-oupstream", "-bcurrent"], unsafe_options=unsafe_options)

    @ddt.data(None, False, True)
    def test_it_uses_shell_or_not_as_specified(self, shell):
        with mock.patch.object(cmd, "safer_popen", wraps=cmd.safer_popen) as popen:
            self.git.execute(["git"], with_exceptions=False, shell=shell)
        self.assertIs(popen.call_args.kwargs["shell"], bool(shell))

    @ddt.data(
        ("None", None),
        ("<valid stream>", subprocess.PIPE),
    )
    def test_it_logs_istream_summary_for_stdin(self, case):
        expected_summary, istream_argument = case
        with self.assertLogs(cmd.__name__, level=logging.DEBUG) as log_watcher:
            self.git.execute(["git", "version"], istream=istream_argument)
        self._assert_logged_for_popen(log_watcher, "stdin", expected_summary)

    def test_it_executes_git_and_returns_result(self):
        self.assertRegex(self.git.execute(["git", "version"]), r"^git version [\d\.]{2}.*$")

    def test_it_output_stream_with_stdout_is_false(self):
        temp_stream = io.BytesIO()
        self.git.execute(
            ["git", "version"],
            output_stream=temp_stream,
            with_stdout=False,
        )
        self.assertEqual(temp_stream.tell(), 0)

    @skipUnless(sys.platform != "win32", "kill_after_timeout is not supported on Windows")
    def test_it_honors_kill_after_timeout_with_output_stream(self):
        output_stream = io.BytesIO()
        command = [
            sys.executable,
            "-c",
            "import sys, time; sys.stdout.write('started\\n'); sys.stdout.flush(); sys.stdout.close(); time.sleep(60)",
        ]

        started = time.monotonic()
        status, _, stderr = self.git.execute(
            command,
            output_stream=output_stream,
            kill_after_timeout=1,
            with_exceptions=False,
            with_extended_output=True,
        )

        self.assertLess(time.monotonic() - started, 5)
        self.assertNotEqual(status, 0)
        self.assertEqual(output_stream.getvalue(), b"started\n")
        self.assertIn("Timeout: the command", stderr)

    @skipUnless(
        sys.platform not in ("win32", "cygwin"),
        "child process lookup requires pgrep or POSIX ps",
    )
    @ddt.data(False, True)
    def test_timeout_kills_direct_child(self, without_pgrep):
        with writable_fixture("empty.sh") as temporary:
            directory = str(temporary.path().resolve())
            marker = Path(directory, "child-survived")
            child_code = (
                "import pathlib, sys, time; time.sleep(2); "
                "pathlib.Path(sys.argv[1]).write_text('survived', encoding='utf-8')"
            )
            parent_code = (
                "import subprocess, sys, time; "
                "subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]]); "
                "time.sleep(30)"
            )
            popen = cmd.Popen

            def portable_popen(args, **kwargs):
                if without_pgrep and args[0] == "pgrep":
                    raise FileNotFoundError("pgrep is not installed")
                return popen(args, **kwargs)

            with mock.patch.object(cmd, "Popen", side_effect=portable_popen):
                status, _, stderr = self.git.execute(
                    [sys.executable, "-c", parent_code, child_code, str(marker)],
                    kill_after_timeout=1,
                    with_exceptions=False,
                    with_extended_output=True,
                )

            self.assertNotEqual(status, 0)
            self.assertIn("Timeout: the command", stderr)
            self.assertFalse(marker.exists(), "the direct child survived the timeout")

    @skipUnless(sys.platform != "win32", "kill_after_timeout is not supported on Windows")
    @ddt.data(False, True)
    def test_timeout_ps_fallback_selects_only_descendants(self, cygwin):
        process = mock.MagicMock()
        process.pid = 1234
        process.communicate.return_value = (b"", b"")
        process.returncode = -signal.SIGKILL
        ps = mock.MagicMock()
        ps.__enter__.return_value = ps
        ps.stdout = mock.MagicMock()
        rows = [b"PID PPID\n", b" 321 1\n", b" 5678 1234\n", b" 9012 5678\n"]
        if cygwin:
            rows = [
                b"UID PID PPID TTY STIME COMMAND\n",
                b"user 321 1 ? 00:00 other\n",
                b"user 5678 1234 ? 00:00 helper\n",
                b"user 9012 5678 ? 00:00 helper\n",
            ]
        ps.stdout.__iter__.side_effect = lambda: iter(rows)

        def portable_popen(args, **kwargs):
            if args[0] == "pgrep":
                raise FileNotFoundError("pgrep is not installed")
            return ps

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(cmd, "safer_popen", return_value=process))
            stack.enter_context(mock.patch.object(cmd, "Popen", side_effect=portable_popen))
            stack.enter_context(mock.patch.object(cmd.sys, "platform", "cygwin" if cygwin else "linux"))
            kill = stack.enter_context(mock.patch.object(cmd.os, "kill"))
            timer = stack.enter_context(mock.patch.object(cmd.threading, "Timer"))
            # Run the timeout callback synchronously, with no real processes or signals.
            timer.return_value.start.side_effect = lambda: timer.call_args.args[1](1234)
            self.git.execute(["git", "version"], kill_after_timeout=1, with_exceptions=False)

        self.assertEqual(
            kill.call_args_list,
            [mock.call(1234, signal.SIGKILL), mock.call(5678, signal.SIGKILL), mock.call(9012, signal.SIGKILL)],
        )

    @skipUnless(sys.platform != "win32", "requires POSIX timeout signalling")
    def test_timeout_without_process_lookup_tools(self):
        process = self.git.execute([sys.executable, "-c", "import time; time.sleep(30)"], as_process=True)
        proc = process.proc
        assert proc is not None
        try:
            with mock.patch.object(cmd, "Popen", side_effect=FileNotFoundError("lookup unavailable")):
                cmd.handle_process_output(process, None, None, kill_after_timeout=0.1)
            self.assertIsNotNone(proc.poll())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
                process._terminate()

    def test_it_executes_git_without_stdout_redirect(self):
        returncode, stdout, stderr = self.git.execute(
            ["git", "version"],
            with_extended_output=True,
            with_stdout=False,
        )
        self.assertEqual(returncode, 0)
        self.assertIsNone(stdout)
        self.assertIsNotNone(stderr)

    @ddt.data(
        # chdir_to_repo, shell, command, use_shell_impostor
        (False, False, ["git", "version"], False),
        (False, True, "git version", False),
        (False, True, "git version", True),
        (True, False, ["git", "version"], False),
        (True, True, "git version", False),
        (True, True, "git version", True),
    )
    def test_it_executes_git_not_from_cwd(self, case):
        chdir_to_repo, shell, command, use_shell_impostor = case
        with writable_fixture(
            "git-command.sh", "impostor", sys.platform, os.environ.get("SystemRoot", ""), use_shell_impostor
        ) as temporary:
            rw_dir = temporary.path().resolve() / "repo"
            repo = Repo(rw_dir)
            self.addCleanup(repo.close)
            with contextlib.ExitStack() as stack:
                if chdir_to_repo:
                    stack.enter_context(cwd(rw_dir))
                if use_shell_impostor:
                    stack.enter_context(_patch_out_env("ComSpec"))

                # Run the command without raising an exception on failure, as the exception
                # message is currently misleading when the command is a string rather than a
                # sequence of strings (it really runs "git", but then wrongly reports "g").
                output = repo.git.execute(command, with_exceptions=False, shell=shell)

            self.assertRegex(output, r"^git version\b")

    @skipUnless(
        sys.platform == "win32",
        "The regression only affected Windows, and this test logic is OS-specific.",
    )
    def test_it_avoids_upcasing_unrelated_environment_variable_names(self):
        old_name = "28f425ca_d5d8_4257_b013_8d63166c8158"
        if old_name == old_name.upper():
            raise RuntimeError("test bug or strange locale: old_name invariant under upcasing")

        # Step 1
        #
        # Set the environment variable in this parent process. Because os.putenv is a
        # thin wrapper around a system API, os.environ never sees the variable in this
        # parent process, so the name is not upcased even on Windows.
        os.putenv(old_name, "1")

        # Step 2
        #
        # Create the child process that inherits the environment variable. The child
        # uses GitPython, and we are testing that it passes the variable with the exact
        # original name to its own child process (the grandchild).
        cmdline = [
            sys.executable,
            fixture_path("env_case.py"),  # Contains steps 3 and 4.
            self.rorepo.working_dir,
            old_name,
        ]

        # Run steps 3 and 4.
        pair_text = subprocess.check_output(cmdline, shell=False, text=True)

        new_name = pair_text.split("=")[0]
        self.assertEqual(new_name, old_name)

    def test_it_accepts_stdin(self):
        filename = fixture_path("cat_file_blob")
        with open(filename, "r") as fh:
            self.assertEqual(
                "70c379b63ffa0795fdbfbc128e5a2818397b7ef8",
                self.git.hash_object(istream=fh, stdin=True),
            )

    @mock.patch.object(Git, "execute")
    def test_it_ignores_false_kwargs(self, git):
        # this_should_not_be_ignored=False implies it *should* be ignored.
        self.git.version(pass_this_kwarg=False)
        self.assertTrue("pass_this_kwarg" not in git.call_args[1])

    def test_it_raises_proper_exception_with_output_stream(self):
        with writable_fixture("empty.sh", "sha1") as temporary, tempfile.TemporaryFile() as tmp_file:
            with self.assertRaises(GitCommandError):
                Git(temporary.path() / "repo").checkout("non-existent-branch", output_stream=tmp_file)

    def test_it_redacts_authorization_extra_header_from_error(self):
        token = "fake-token-1234"
        command = [
            "git",
            "-c",
            "http.extraHeader=Authorization: Bearer %s" % token,
            "rev-parse",
            "--verify",
            "refs/does-not-exist",
        ]

        with self.assertRaises(GitCommandError) as context:
            self.git.execute(command)

        message = str(context.exception)
        self.assertNotIn(token, message)
        self.assertIn("http.extraHeader=Authorization: *****", message)

    @ddt.data(
        (
            "--config=http.https://alice@host.proxy=http://bob:token@proxy",
            "--config=http.https://*****@host.proxy=http://*****:*****@proxy",
        ),
        (
            "-curl.https://user:token@host/.insteadOf=https://old/",
            "-curl.https://*****:*****@host/.insteadOf=https://old/",
        ),
    )
    @ddt.unpack
    def test_clone_redacts_config_urls_from_trace_and_error(self, option, expected):
        for trace in (True, "full"):
            with self.subTest(trace=trace), writable_fixture("repo.sh", "empty") as temporary:
                directory = temporary.path() / "alice-bob-user-token"
                with mock.patch.object(Git, "GIT_PYTHON_TRACE", trace):
                    with self.assertLogs("git.cmd", level="INFO") as logs:
                        with self.assertRaises(GitCommandError) as context:
                            Repo.clone_from(
                                osp.join(directory, "missing-source"),
                                osp.join(directory, "destination"),
                                multi_options=[option],
                                allow_unsafe_options=True,
                            )
                self.assertIn(expected, context.exception.command)
                message = str(context.exception)
                assert logs is not None
                log_output = " ".join(logs.output)
                for path in (str(directory), directory.as_posix()):
                    message = message.replace(path, "<fixture>")
                    log_output = log_output.replace(path, "<fixture>")
                self.assertIn(expected, log_output)
                for credential in ("alice", "bob", "user", "token"):
                    self.assertNotIn(credential, message)
                    self.assertNotIn(credential, log_output)

    def test_full_trace_redacts_credentials_in_output(self):
        url = "https://ci-user:dummy-token@example.invalid/x.git"
        header = "AUTHORIZATION: basic dummy-header"
        redacted_url = "https://*****:*****@example.invalid/x.git"
        redacted_header = "AUTHORIZATION: *****"

        def read_config(repo):
            with repo.config_reader("repository") as reader:
                return "%s\n%s" % (
                    reader.get_value('remote "origin"', "url"),
                    reader.get_value('http "https://example.invalid/"', "extraheader"),
                )

        directory = read_only_fixture("git-command.sh", "credentials")
        # The Gix backend can read configuration without running Git.
        with mock.patch.object(_backend, "gix", None), Repo(directory / "repo") as repo:
            for name, read, secrets, redacted in (
                ("urls", lambda: "\n".join(repo.remote("origin").urls), (url,), (redacted_url,)),
                ("list", lambda: repo.git.config("--local", "--list"), (url, header), (redacted_url, redacted_header)),
                ("get", lambda: repo.git.config("--get-regexp", "extraheader"), (header,), (redacted_header,)),
                ("reader", lambda: read_config(repo), (url, header), (redacted_url, redacted_header)),
            ):
                with self.subTest(name), mock.patch.object(Git, "GIT_PYTHON_TRACE", "full"):
                    with self.assertLogs("git.cmd", level="INFO") as logs:
                        output = read()
                    for secret in secrets:
                        self.assertIn(secret, output)
                    assert logs is not None
                    log_output = "\n".join(logs.output)
                    for expected in redacted:
                        self.assertIn(expected, log_output)
                    for credential in ("ci-user", "dummy-token", "dummy-header"):
                        self.assertNotIn(credential, log_output)

    def test_full_trace_redacts_credentials_in_stderr(self):
        url = "https://ci-user:dummy-token@example.invalid/x.git"
        script = "import os, sys; sys.stderr.write('fatal: cannot use ' + os.environ['REMOTE_URL'])"
        with mock.patch.object(Git, "GIT_PYTHON_TRACE", "full"):
            with self.assertLogs("git.cmd", level="INFO") as logs:
                _, _, stderr = self.git.execute(
                    [sys.executable, "-c", script], with_extended_output=True, env={"REMOTE_URL": url}
                )
        self.assertEqual(stderr, "fatal: cannot use " + url)
        assert logs is not None
        self.assertIn("stderr: 'fatal: cannot use https://*****:*****@example.invalid/x.git'", logs.output[0])

    def test_it_accepts_environment_variables(self):
        filename = fixture_path("ls_tree_empty")
        with writable_fixture("empty.sh", "sha1") as temporary, open(filename, "r") as fh:
            command = Git(temporary.path() / "repo")
            tree = command.mktree(istream=fh)
            env = {
                "GIT_AUTHOR_NAME": "Author Name",
                "GIT_AUTHOR_EMAIL": "author@example.com",
                "GIT_AUTHOR_DATE": "1400000000+0000",
                "GIT_COMMITTER_NAME": "Committer Name",
                "GIT_COMMITTER_EMAIL": "committer@example.com",
                "GIT_COMMITTER_DATE": "1500000000+0000",
            }
            commit = command.commit_tree(tree, m="message", env=env)
            self.assertEqual(commit, "4cfd6b0314682d5a58f80be39850bad1640e9241")

    def test_persistent_cat_file_command(self):
        # Read header only.
        hexsha = self.rorepo.commit("root").hexsha
        g = self.git.cat_file(batch_check=True, istream=subprocess.PIPE, as_process=True)
        g.stdin.write((hexsha + "\n").encode("ascii"))
        g.stdin.flush()
        obj_info = g.stdout.readline()

        # Read header + data.
        g = self.git.cat_file(batch=True, istream=subprocess.PIPE, as_process=True)
        g.stdin.write((hexsha + "\n").encode("ascii"))
        g.stdin.flush()
        obj_info_two = g.stdout.readline()
        self.assertEqual(obj_info, obj_info_two)

        # Read data - have to read it in one large chunk.
        size = int(obj_info.split()[2])
        g.stdout.read(size)
        g.stdout.read(1)

        # Now we should be able to read a new object.
        g.stdin.write((hexsha + "\n").encode("ascii"))
        g.stdin.flush()
        self.assertEqual(g.stdout.readline(), obj_info)

        # Same can be achieved using the respective command functions.
        hexsha, typename, size = self.git.get_object_header(hexsha)
        hexsha, typename_two, size_two, _ = self.git.get_object_data(hexsha)
        self.assertEqual(typename, typename_two)
        self.assertEqual(size, size_two)

    def test_object_header_sends_each_name_as_one_record(self):
        hexsha = self.rorepo.commit("root").hexsha
        git = Git(self.rorepo.working_dir)
        header = git.get_object_header(hexsha)

        for query in (hexsha + "\n", "HEAD\nHEAD"):
            expected = subprocess.check_output(
                [Git.GIT_PYTHON_GIT_EXECUTABLE or Git.git_exec_name, "cat-file", "--batch-check", "-Z"],
                input=query.encode("ascii") + b"\0",
                cwd=self.rorepo.working_dir,
            )
            self.assertEqual(expected, query.encode("ascii") + b" missing\0")
            self.assertRaises(ValueError, git.get_object_header, query)

        # The persistent command is still in step, so this is not HEAD's header.
        self.assertEqual(git.get_object_header(hexsha), header)

    def test_version_info(self):
        """The version_info attribute is a tuple of up to four ints."""
        v = self.git.version_info
        self.assertIsInstance(v, tuple)
        self.assertLessEqual(len(v), 4)
        for n in v:
            self.assertIsInstance(n, int)

    def test_version_info_pickleable(self):
        """The version_info attribute is usable on unpickled Git instances."""
        deserialized = pickle.loads(pickle.dumps(self.git))
        v = deserialized.version_info
        self.assertIsInstance(v, tuple)
        self.assertLessEqual(len(v), 4)
        for n in v:
            self.assertIsInstance(n, int)

    @ddt.data(
        (("123", "456", "789"), (123, 456, 789)),
        (("12", "34", "56", "78"), (12, 34, 56, 78)),
        (("12", "34", "56", "78", "90"), (12, 34, 56, 78)),
        (("1", "2", "a", "3"), (1, 2)),
        (("1", "-2", "3"), (1,)),
        (("1", "2a", "3"), (1,)),  # Subject to change.
    )
    def test_version_info_is_leading_numbers(self, case):
        fake_fields, expected_version_info = case
        with _rollback_refresh():
            with _fake_git(*fake_fields) as path:
                refresh(path)
                new_git = Git()
                self.assertEqual(new_git.version_info, expected_version_info)

    def test_git_exc_name_is_git(self):
        self.assertEqual(self.git.git_exec_name, "git")

    def test_cmd_override(self):
        """Directly set bad GIT_PYTHON_GIT_EXECUTABLE causes git operations to raise."""
        bad_path = osp.join("some", "path", "which", "doesn't", "exist", "gitbinary")
        with mock.patch.object(Git, "GIT_PYTHON_GIT_EXECUTABLE", bad_path):
            with self.assertRaises(GitCommandNotFound) as ctx:
                self.git.version()
            self.assertEqual(ctx.exception.command, [bad_path, "version"])

    @ddt.data(("0",), ("q",), ("quiet",), ("s",), ("silence",), ("silent",), ("n",), ("none",))
    def test_initial_refresh_from_bad_git_path_env_quiet(self, case):
        """In "q" mode, bad initial path sets "git" and is quiet."""
        (mode,) = case
        set_vars = {
            "GIT_PYTHON_GIT_EXECUTABLE": str(Path("yada").absolute()),  # Any bad path.
            "GIT_PYTHON_REFRESH": mode,
        }
        with _rollback_refresh():
            Git.GIT_PYTHON_GIT_EXECUTABLE = None  # Simulate startup.

            with mock.patch.dict(os.environ, set_vars):
                refresh()
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, "git")

    @ddt.data(("1",), ("w",), ("warn",), ("warning",), ("l",), ("log",))
    def test_initial_refresh_from_bad_git_path_env_warn(self, case):
        """In "w" mode, bad initial path sets "git" and warns, by logging."""
        (mode,) = case
        env_vars = {
            "GIT_PYTHON_GIT_EXECUTABLE": str(Path("yada").absolute()),  # Any bad path.
            "GIT_PYTHON_REFRESH": mode,
        }
        with _rollback_refresh():
            Git.GIT_PYTHON_GIT_EXECUTABLE = None  # Simulate startup.

            with mock.patch.dict(os.environ, env_vars):
                with self.assertLogs(cmd.__name__, logging.CRITICAL) as ctx:
                    refresh()
                assert ctx is not None
                self.assertEqual(len(ctx.records), 1)
                message = ctx.records[0].getMessage()
                self.assertRegex(message, r"\ABad git executable.\n")
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, "git")

    @ddt.data(("2",), ("r",), ("raise",), ("e",), ("error",))
    def test_initial_refresh_from_bad_git_path_env_error(self, case):
        """In "e" mode, bad initial path raises an exception."""
        (mode,) = case
        env_vars = {
            "GIT_PYTHON_GIT_EXECUTABLE": str(Path("yada").absolute()),  # Any bad path.
            "GIT_PYTHON_REFRESH": mode,
        }
        with _rollback_refresh():
            Git.GIT_PYTHON_GIT_EXECUTABLE = None  # Simulate startup.

            with mock.patch.dict(os.environ, env_vars):
                with self.assertRaisesRegex(ImportError, r"\ABad git executable.\n"):
                    refresh()

    def test_initial_refresh_from_good_absolute_git_path_env(self):
        """Good initial absolute path from environment is set."""
        absolute_path = shutil.which("git")

        with _rollback_refresh():
            Git.GIT_PYTHON_GIT_EXECUTABLE = None  # Simulate startup.

            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": absolute_path}):
                refresh()
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, absolute_path)

    def test_initial_refresh_from_good_relative_git_path_env(self):
        """Good initial relative path from environment is kept relative and set."""
        with _rollback_refresh():
            # Set the fallback to a string that wouldn't work and isn't "git", so we are
            # more likely to detect if "git" is not set from the environment variable.
            with mock.patch.object(Git, "git_exec_name", ""):
                Git.GIT_PYTHON_GIT_EXECUTABLE = None  # Simulate startup.

                # Now observe if setting the environment variable to "git" takes effect.
                with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": "git"}):
                    refresh()
                    self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, "git")

    def test_refresh_from_bad_absolute_git_path_env(self):
        """Bad absolute path from environment is reported and not set."""
        absolute_path = str(Path("yada").absolute())
        expected_pattern = rf"\n[ \t]*cmdline: {re.escape(absolute_path)}\Z"

        with _rollback_refresh() as old_git_executable:
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": absolute_path}):
                with self.assertRaisesRegex(GitCommandNotFound, expected_pattern):
                    refresh()
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, old_git_executable)

    def test_refresh_from_bad_relative_git_path_env(self):
        """Bad relative path from environment is kept relative and reported, not set."""
        # Relative paths are not resolved when refresh() is called with no arguments, so
        # use a string that's very unlikely to be a command name found in a path lookup.
        relative_path = "yada-e47e70c6-acbf-40f8-ad65-13af93c2195b"
        expected_pattern = rf"\n[ \t]*cmdline: {re.escape(relative_path)}\Z"

        with _rollback_refresh() as old_git_executable:
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": relative_path}):
                with self.assertRaisesRegex(GitCommandNotFound, expected_pattern):
                    refresh()
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, old_git_executable)

    def test_refresh_from_good_absolute_git_path_env(self):
        """Good absolute path from environment is set."""
        absolute_path = shutil.which("git")

        with _rollback_refresh():
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": absolute_path}):
                refresh()
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, absolute_path)

    def test_refresh_from_good_relative_git_path_env(self):
        """Good relative path from environment is kept relative and set."""
        with _rollback_refresh():
            # Set as the executable name a string that wouldn't work and isn't "git".
            Git.GIT_PYTHON_GIT_EXECUTABLE = ""

            # Now observe if setting the environment variable to "git" takes effect.
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": "git"}):
                refresh()
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, "git")

    def test_refresh_with_bad_absolute_git_path_arg(self):
        """Bad absolute path arg is reported and not set."""
        absolute_path = str(Path("yada").absolute())
        expected_pattern = rf"\n[ \t]*cmdline: {re.escape(absolute_path)}\Z"

        with _rollback_refresh() as old_git_executable:
            with self.assertRaisesRegex(GitCommandNotFound, expected_pattern):
                refresh(absolute_path)
            self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, old_git_executable)

    def test_refresh_with_bad_relative_git_path_arg(self):
        """Bad relative path arg is resolved to absolute path and reported, not set."""
        absolute_path = str(Path("yada").absolute())
        expected_pattern = rf"\n[ \t]*cmdline: {re.escape(absolute_path)}\Z"

        with _rollback_refresh() as old_git_executable:
            with self.assertRaisesRegex(GitCommandNotFound, expected_pattern):
                refresh("yada")
            self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, old_git_executable)

    def test_refresh_with_good_absolute_git_path_arg(self):
        """Good absolute path arg is set."""
        absolute_path = shutil.which("git")

        with _rollback_refresh():
            refresh(absolute_path)
            self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, absolute_path)

    def test_refresh_with_good_relative_git_path_arg(self):
        """Good relative path arg is resolved to absolute path and set."""
        absolute_path = shutil.which("git")
        assert absolute_path is not None
        dirname, basename = osp.split(absolute_path)

        with cwd(dirname):
            # getcwd may resolve directory symlinks, such as Homebrew's opt/git in PATH.
            expected_path = osp.join(os.getcwd(), basename)
            with _rollback_refresh():
                refresh(basename)
                self.assertEqual(self.git.GIT_PYTHON_GIT_EXECUTABLE, expected_path)

    def test_version_info_is_cached(self):
        fake_version_info = (123, 456, 789)
        with _rollback_refresh():
            with _fake_git(*fake_version_info, write=True) as path:
                new_git = Git()  # Not cached yet.
                refresh(path)
                self.assertEqual(new_git.version_info, fake_version_info)
                os.remove(path)  # Arrange that a second subprocess call would fail.
                self.assertEqual(new_git.version_info, fake_version_info)

    def test_version_info_cache_is_per_instance(self):
        with _rollback_refresh():
            with _fake_git(123, 456, 789, write=True) as path:
                git1 = Git()
                git2 = Git()
                refresh(path)
                git1.version_info
                os.remove(path)  # Arrange that the second subprocess call will fail.
                with self.assertRaises(GitCommandNotFound):
                    git2.version_info
                git1.version_info

    def test_minimum_version_shares_context_and_detects_replacement(self):
        def calls():
            return _backend.statistics().get(("Git.execute", "CLI process"), 0)

        with _rollback_refresh(), _fake_git(2, 54, 0, write=True) as path:
            refresh(path)
            count = calls()
            Git()._require_version()
            Git()._require_version()
            self.assertEqual(calls() - count, 1)
            custom = Git()
            custom.update_environment(GITPYTHON_VERSION_CONTEXT="different")
            for command in (Git(Path(path).parent), custom):
                count = calls()
                command._require_version()
                self.assertEqual(calls() - count, 1)
            with _fake_git(2, 51, 0, write=True) as older:
                shutil.copy(older, path)
                with self.assertRaises(UnsupportedOperation):
                    Git()._require_version()

    def test_minimum_version_detects_new_executable_earlier_in_path(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(_rollback_refresh())
            older = Path(stack.enter_context(_fake_git(2, 51, 0, write=True)))
            newer = Path(stack.enter_context(_fake_git(2, 54, 0, write=True)))
            stack.enter_context(mock.patch.dict(os.environ, {"PATH": f"{older.parent}{os.pathsep}{newer.parent}"}))
            stack.enter_context(_patch_out_env("GIT_PYTHON_GIT_EXECUTABLE"))
            if sys.platform == "win32":
                stack.enter_context(mock.patch.object(Git, "git_exec_name", "git.cmd"))
            _rename_with_stem(newer, "git")
            refresh()
            Git()._require_version()
            _rename_with_stem(older, "git")
            with self.assertRaises(UnsupportedOperation):
                Git()._require_version()

    def test_version_info_cache_is_not_pickled(self):
        with _rollback_refresh():
            with _fake_git(123, 456, 789, write=True) as path:
                git1 = Git()
                refresh(path)
                git1.version_info
                git2 = pickle.loads(pickle.dumps(git1))
                os.remove(path)  # Arrange that the second subprocess call will fail.
                with self.assertRaises(GitCommandNotFound):
                    git2.version_info
                git1.version_info

    def test_successful_refresh_with_arg_invalidates_cached_version_info(self):
        with _rollback_refresh():
            with _fake_git(11, 111, 1) as path1:
                with _fake_git(22, 222, 2) as path2:
                    new_git = Git()
                    refresh(path1)
                    new_git.version_info
                    refresh(path2)
                    self.assertEqual(new_git.version_info, (22, 222, 2))

    def test_failed_refresh_with_arg_does_not_invalidate_cached_version_info(self):
        with _rollback_refresh():
            with _fake_git(11, 111, 1, write=True) as path1:
                with _fake_git(22, 222, 2, write=True) as path2:
                    new_git = Git()
                    refresh(path1)
                    new_git.version_info
                    os.remove(path1)  # Arrange that a repeat call for path1 would fail.
                    os.remove(path2)  # Arrange that the new call for path2 will fail.
                    with self.assertRaises(GitCommandNotFound):
                        refresh(path2)
                    self.assertEqual(new_git.version_info, (11, 111, 1))

    def test_successful_refresh_with_same_arg_invalidates_cached_version_info(self):
        """Changing git at the same path and refreshing affects version_info."""
        with _rollback_refresh():
            with _fake_git(11, 111, 1, write=True) as path1:
                with _fake_git(22, 222, 2, write=True) as path2:
                    new_git = Git()
                    refresh(path1)
                    new_git.version_info
                    shutil.copy(path2, path1)
                    refresh(path1)  # The fake git at path1 has a different version now.
                    self.assertEqual(new_git.version_info, (22, 222, 2))

    def test_successful_refresh_with_env_invalidates_cached_version_info(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(_rollback_refresh())
            path1 = stack.enter_context(_fake_git(11, 111, 1))
            path2 = stack.enter_context(_fake_git(22, 222, 2))
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": path1}):
                new_git = Git()
                refresh()
                new_git.version_info
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": path2}):
                refresh()
                self.assertEqual(new_git.version_info, (22, 222, 2))

    def test_failed_refresh_with_env_does_not_invalidate_cached_version_info(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(_rollback_refresh())
            path1 = stack.enter_context(_fake_git(11, 111, 1, write=True))
            path2 = stack.enter_context(_fake_git(22, 222, 2, write=True))
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": path1}):
                new_git = Git()
                refresh()
                new_git.version_info
            os.remove(path1)  # Arrange that a repeat call for path1 would fail.
            os.remove(path2)  # Arrange that the new call for path2 will fail.
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": path2}):
                with self.assertRaises(GitCommandNotFound):
                    refresh(path2)
                self.assertEqual(new_git.version_info, (11, 111, 1))

    def test_successful_refresh_with_same_env_invalidates_cached_version_info(self):
        """Changing git at the same path/command and refreshing affects version_info."""
        with contextlib.ExitStack() as stack:
            stack.enter_context(_rollback_refresh())
            path1 = stack.enter_context(_fake_git(11, 111, 1, write=True))
            path2 = stack.enter_context(_fake_git(22, 222, 2, write=True))
            with mock.patch.dict(os.environ, {"GIT_PYTHON_GIT_EXECUTABLE": path1}):
                new_git = Git()
                refresh()
                new_git.version_info
                shutil.copy(path2, path1)
                refresh()  # The fake git at path1 has a different version now.
                self.assertEqual(new_git.version_info, (22, 222, 2))

    def test_successful_default_refresh_invalidates_cached_version_info(self):
        """Refreshing updates version after a filesystem change adds a git command."""
        # The key assertion here is the last. The others mainly verify the test itself.
        with contextlib.ExitStack() as stack:
            stack.enter_context(_rollback_refresh())

            path1 = Path(stack.enter_context(_fake_git(11, 111, 1, write=True)))
            path2 = Path(stack.enter_context(_fake_git(22, 222, 2, write=True)))

            new_path_var = f"{path1.parent}{os.pathsep}{path2.parent}"
            stack.enter_context(mock.patch.dict(os.environ, {"PATH": new_path_var}))
            stack.enter_context(_patch_out_env("GIT_PYTHON_GIT_EXECUTABLE"))

            if sys.platform == "win32":
                # The fake executable is a batch file. Name its extension explicitly
                # so PATH lookup works without a shell, including version probes.
                stack.enter_context(mock.patch.object(Git, "git_exec_name", "git.cmd"))

            new_git = Git()
            _rename_with_stem(path2, "git")  # "Install" git, "late" in the PATH.
            refresh()
            self.assertEqual(new_git.version_info, (22, 222, 2), 'before "downgrade"')
            _rename_with_stem(path1, "git")  # "Install" another, higher priority.
            self.assertEqual(new_git.version_info, (22, 222, 2), "stale version")
            refresh()
            self.assertEqual(new_git.version_info, (11, 111, 1), "fresh version")

    def test_options_are_passed_to_git(self):
        # This works because any command after git --version is ignored.
        git_version = self.git(version=True).NoOp()
        git_command_version = self.git.version()
        self.assertEqual(git_version, git_command_version)

    def test_persistent_options(self):
        git_command_version = self.git.version()
        # Analog to test_options_are_passed_to_git.
        self.git.set_persistent_git_options(version=True)
        git_version = self.git.NoOp()
        self.assertEqual(git_version, git_command_version)
        # Subsequent calls keep this option:
        git_version_2 = self.git.NoOp()
        self.assertEqual(git_version_2, git_command_version)

        # Reset to empty:
        self.git.set_persistent_git_options()
        self.assertRaises(GitCommandError, self.git.NoOp)

    def test_single_char_git_options_are_passed_to_git(self):
        input_value = "TestValue"
        output_value = self.git(c="user.name=%s" % input_value).config("--get", "user.name")
        self.assertEqual(input_value, output_value)

    def test_one_shot_options_belong_to_the_returned_wrapper(self):
        with self.git.custom_environment(GIT_EDITOR="original"):
            configured = self.git(c="core.editor=one-shot")
            configured.update_environment(GIT_EDITOR="configured")
            self.assertEqual(self.git.var("GIT_EDITOR"), "original")
            self.assertEqual(configured.var("GIT_EDITOR"), "configured")

        configured = self.git(c="gitpython.oneShot=first")
        other = self.git(c="gitpython.oneShot=second")
        with self.assertRaises(GitCommandError):
            self.git.config("--get", "gitpython.oneShot")
        self.assertEqual(configured.config("--get", "gitpython.oneShot"), "first")
        self.assertEqual(other.config("--get", "gitpython.oneShot"), "second")
        with self.assertRaises(GitCommandError):
            configured.config("--get", "gitpython.oneShot")

    def test_one_shot_options_preserve_subclass_state(self):
        class CustomGit(Git):
            __slots__ = ("label", "__dict__")
            extra: str

        git = CustomGit(self.git.working_dir)
        git.label = "label"
        git.extra = "extra"
        configured = git(version=True)
        assert isinstance(configured, CustomGit)
        self.assertEqual((configured.label, configured.extra), ("label", "extra"))
        self.assertEqual(configured.NoOp(), git.version())

    def test_change_to_transform_kwargs_does_not_break_command_options(self):
        self.git.log(n=1)

    def test_insert_after_kwarg_raises(self):
        # This isn't a complete add command, which doesn't matter here.
        self.assertRaises(ValueError, self.git.remote, "add", insert_kwargs_after="foo")

    def test_env_vars_passed_to_git(self):
        editor = "non_existent_editor"
        with mock.patch.dict(os.environ, {"GIT_EDITOR": editor}):
            self.assertEqual(self.git.var("GIT_EDITOR"), editor)

    @with_rw_directory(script="git-command.sh", args=("environment",))
    def test_environment(self, rw_dir):
        # Sanity check.
        self.assertEqual(self.git.environment(), {})

        # Make sure the context manager works and cleans up after itself.
        with self.git.custom_environment(PWD="/tmp"):
            self.assertEqual(self.git.environment(), {"PWD": "/tmp"})

        self.assertEqual(self.git.environment(), {})

        old_env = self.git.update_environment(VARKEY="VARVALUE")
        # The returned dict can be used to revert the change, hence why it has
        # an entry with value 'None'.
        self.assertEqual(old_env, {"VARKEY": None})
        self.assertEqual(self.git.environment(), {"VARKEY": "VARVALUE"})

        new_env = self.git.update_environment(**old_env)
        self.assertEqual(new_env, {"VARKEY": "VARVALUE"})
        self.assertEqual(self.git.environment(), {})

        path = osp.join(rw_dir, "failing-script.sh")
        rw_repo = Repo(osp.join(rw_dir, "repo"))
        self.addCleanup(rw_repo.close)
        remote = rw_repo.remote("ssh-origin")

        with rw_repo.git.custom_environment(GIT_SSH=path):
            try:
                remote.fetch()
            except GitCommandError as err:
                self.assertIn("FOO", str(err))

    def test_handle_process_output(self):
        from git.cmd import handle_process_output, safer_popen

        expected_line_count = 5002
        actual_lines = [None, [], []]

        def stdout_handler(line):
            actual_lines[1].append(line)

        def stderr_handler(line):
            actual_lines[2].append(line)

        cmdline = [
            sys.executable,
            "-S",  # Keep any `CoverageWarning` messages out of the subprocess stderr.
            fixture_path("cat_file.py"),
            str(fixture_path("issue-301_stderr")),
        ]
        proc = safer_popen(
            cmdline,
            stdin=None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )

        handle_process_output(proc, stdout_handler, stderr_handler, finalize_process)

        self.assertEqual(len(actual_lines[1]), expected_line_count, repr(actual_lines[1]))
        self.assertEqual(len(actual_lines[2]), expected_line_count, repr(actual_lines[2]))

    @skipUnless(sys.platform != "win32", "requires POSIX timeout signalling")
    @ddt.data((False, False), (True, False), (False, True), (True, True))
    @ddt.unpack
    def test_timeout_does_not_wait_for_blocked_output_handler(self, stderr, exits):
        release = threading.Event()
        finished = threading.Event()

        def handler(line):
            try:
                release.wait(5)
            finally:
                finished.set()

        process = self.git.execute(
            [
                sys.executable,
                "-c",
                "import sys, time; "
                "print('ready', file=sys.stderr if sys.argv[1] == 'True' else sys.stdout, flush=True); "
                "time.sleep(0 if sys.argv[2] == 'True' else 30)",
                str(stderr),
                str(exits),
            ],
            as_process=True,
        )
        if exits:
            assert process.proc is not None
            self.assertEqual(process.proc.wait(timeout=5), 0)
        started = time.monotonic()
        try:
            with mock.patch.object(cmd, "_kill_process", wraps=cmd._kill_process) as kill_process:
                cmd.handle_process_output(
                    process, None if stderr else handler, handler if stderr else None, kill_after_timeout=0.5
                )
                if exits:
                    kill_process.assert_not_called()
            self.assertLess(time.monotonic() - started, 3)
            with self.assertRaisesRegex(GitCommandError, "process killed because it timed out") as error:
                process.wait(stderr="fatal: earlier remote error" if stderr else b"fatal: earlier remote error")
            self.assertNotEqual(error.exception.status, 0)
            self.assertIn("fatal: earlier remote error", error.exception.stderr)
        finally:
            release.set()
            self.assertTrue(finished.wait(5))

    def test_execute_kwargs_set_agrees_with_method(self):
        parameter_names = inspect.signature(cmd.Git.execute).parameters.keys()
        self_param, command_param, *most_params, extra_kwargs_param = parameter_names
        self.assertEqual(self_param, "self")
        self.assertEqual(command_param, "command")
        self.assertEqual(set(most_params), cmd.execute_kwargs)  # Most important.
        self.assertEqual(extra_kwargs_param, "subprocess_kwargs")
