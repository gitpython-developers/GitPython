"""Command wrappers apply safety checks before starting Git."""

from pathlib import Path
from unittest import mock

import pytest

from git import Git, GitCommandError, Remote, _backend
from git.exc import UnsafeOptionError, UnsafeProtocolError
from test.lib.fixtures import fixture_repo


@pytest.mark.parametrize(
    "method, args, kwargs",
    [
        ("init", (), {"template": "unused"}),
        ("clone", ("-quunused",), {}),
        ("clone", (), {"q": "uunused", "split_single_char_options": False}),
        ("fetch", (), {"upl": True}),
        ("fetch", (), {"q": [None, "--upload-pack"]}),
        ("pull", (), {"upload_pack": True}),
        ("push", (), {"receive_pack": True}),
        ("remote", ("update",), {"p": "--upload-pack", "insert_kwargs_after": "update"}),
        ("archive", ("--add-file=unused",), {}),
        ("rev_list", (), {"output": "unused"}),
        ("merge_base", (), {"o": "unused"}),
        ("blame", ("-wSunused",), {}),
        ("diff_tree", ("-pOunused",), {}),
        ("tag", (), {"file": "unused"}),
        ("tag", ("-m", "--", "--sign"), {}),
        ("read_tree", (), {"index_output": "unused"}),
        ("checkout_index", (), {"prefix": "unused"}),
        ("checkout", (), {"pathspec_from_file": 0}),
        ("checkout", ("-mp",), {}),
        ("commit", (), {"file": "unused"}),
        ("reset", ("-p",), {}),
        ("rm", (), {"pathspec_from": "unused"}),
        ("mv", (), {"pathspec_from_file": "unused"}),
        ("interpret_trailers", (), {"in_place": True}),
    ],
)
@pytest.mark.parametrize("managed", [False, True])
def test_git_command_entry_points_check_unsafe_options(method, args, kwargs, managed):
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        command = repo.git
        invoke = command._call_process_safe if managed else command._call_process
        with mock.patch.object(Git, "execute") as execute, mock.patch.object(_backend, "dispatch") as dispatch:
            with pytest.raises(UnsafeOptionError):
                invoke(method, *args, **kwargs)
            execute.assert_not_called()
            dispatch.assert_not_called()


@pytest.mark.parametrize(
    "global_options",
    [("-c", "core.abbrev=no"), ("--attr-source", "HEAD"), ("--attr-source=HEAD",)],
)
def test_git_execute_checks_direct_git_argv(global_options):
    command = [Git.GIT_PYTHON_GIT_EXECUTABLE, *global_options, "diff", "--output"]
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        with mock.patch("git.cmd.safer_popen", side_effect=AssertionError("Git must not run")) as popen:
            with pytest.raises(UnsafeOptionError, match="--output"):
                repo.git.execute(command)
            popen.assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        ("-m", "--sign", "--edit"),
        ("--message", "--sign", "--edit"),
        ("--format", "-m", "--edit"),
        ("--form", "-m", "--edit"),
    ],
)
def test_tag_checks_flags_after_split_option_values(args):
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        with mock.patch.object(Git, "execute") as execute:
            with pytest.raises(UnsafeOptionError, match="--edit"):
                repo.git.tag(*args)
            execute.assert_not_called()


def test_git_command_opt_in_applies_to_one_call():
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        with mock.patch.object(Git, "execute", return_value="") as execute:
            repo.git.diff(output="unused", allow_unsafe_options=True)
            execute.assert_called_once()
            assert execute.call_args.args[0][-2:] == ["diff", "--output=unused"]
            execute.reset_mock()
            with pytest.raises(UnsafeOptionError):
                repo.git.diff(output="unused")
            execute.assert_not_called()
            repo.git.diff("--raw", "--", "--output=literal-file", output=False, orderfile=[])
            assert execute.call_args.args[0][-4:] == ["diff", "--raw", "--", "--output=literal-file"]


@pytest.mark.parametrize("allow_unsafe_options", [False, True])
@pytest.mark.parametrize(
    "args, kwargs",
    [
        (("ext::helper",), {}),
        (("ext::",), {}),
        (("custom::address",), {}),
        (("1custom+v2.test-name::address",), {}),
        (("https::address",), {}),
        (("1custom+v2.test-name://example.invalid/repo.git",), {}),
        (("HTTPS://example.invalid/repo.git",), {}),
        (("fd://",), {}),
        (("::address",), {}),
        (("custom::\naddress",), {}),
        ((["--refs", ("ext::helper",)],), {}),
        ((None, "--", "ext::helper", "HEAD"), {}),
        ((Path("ext::helper"),), {}),
        ((), {"q": "ext::helper"}),
        ((), {"q": "custom://example.invalid/repo.git"}),
        ((), {"h": ["ext::helper"]}),
        ((), {"-": "ext::helper"}),
        ((), {"o": [True, "ext::helper"]}),
        (("--server-option",), {"o": "ext::helper", "insert_kwargs_after": "--server-option"}),
    ],
)
def test_ls_remote_rejects_unsafe_protocols(args, kwargs, allow_unsafe_options):
    with mock.patch.object(Git, "execute", side_effect=AssertionError("Git must not run")) as run:
        with pytest.raises(UnsafeProtocolError):
            Git().ls_remote(*args, allow_unsafe_options=allow_unsafe_options, **kwargs)
        run.assert_not_called()


@pytest.mark.parametrize("through_repo", (False, True))
@pytest.mark.parametrize("remote", ("ext::helper", "ext://helper", "custom://example.invalid/repo.git"))
def test_ls_remote_protocol_guard_at_both_entry_points(tmp_path, through_repo, remote):
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        command = repo.git if through_repo else Git()
        with mock.patch.object(Git, "execute", return_value="refs") as execute:
            for allow_unsafe_options in (False, True):
                with pytest.raises(UnsafeProtocolError):
                    command.ls_remote(remote, allow_unsafe_options=allow_unsafe_options)
            execute.assert_not_called()

            url = "ssh://git@[2001:db8::1]/repo.git"
            assert command.ls_remote(url) == "refs"
            execute.assert_called_once_with([Git.GIT_PYTHON_GIT_EXECUTABLE, "ls-remote", url])
            execute.reset_mock()

            with pytest.raises(UnsafeOptionError):
                command.ls_remote(remote, upload_pack="helper", allow_unsafe_protocols=True)
            execute.assert_not_called()
            assert command.ls_remote(remote, allow_unsafe_protocols=True) == "refs"
            execute.assert_called_once_with([Git.GIT_PYTHON_GIT_EXECUTABLE, "ls-remote", remote])


@pytest.mark.parametrize(
    "args, kwargs",
    [
        ((), {}),
        ((None,), {}),
        (("origin", "HEAD"), {"h": True}),
        (("http://example.com/repo.git",), {}),
        (("https://example.com/repo.git",), {}),
        (("ftp://example.com/repo.git",), {}),
        (("ftps://example.com/repo.git",), {}),
        (("git://example.com/repo.git",), {}),
        (("git+ssh://example.com/repo.git",), {}),
        (("ssh+git://example.com/repo.git",), {}),
        (("file:///repo.git",), {}),
        (("rsync://example.com/repo.git",), {}),
        (("git@example.com:repo.git",), {}),
        (("C:/repo.git",), {}),
        ((r"C:\repo.git",), {}),
        (("origin",), {"o": "key=value"}),
        (("origin",), {"server_option": "key::value"}),
    ],
)
def test_ls_remote_preserves_safe_arguments(args, kwargs):
    with mock.patch.object(Git, "execute", return_value="refs") as run:
        assert Git().ls_remote(*args, **kwargs) == "refs"
        run.assert_called_once()


@pytest.mark.parametrize(
    "url",
    [
        "https://[::1]/repo.git",
        "ssh://git@[2001:db8::1]/repo.git",
        "https://example.com/repo::name",
        "git@example.com:repo::name",
        "./repo::name",
    ],
)
def test_ls_remote_preserves_double_colons_outside_helper_selector(url):
    assert Git().ls_remote(url, get_url=True) == url


def test_ls_remote_unsafe_opt_ins_are_independent():
    with mock.patch.object(Git, "execute", return_value="refs") as run:
        with pytest.raises(UnsafeOptionError):
            Git().ls_remote("origin", upload_pack="helper", allow_unsafe_protocols=True)
        run.assert_not_called()
        assert (
            Git().ls_remote("ext::helper", upload_pack="helper", allow_unsafe_protocols=True, allow_unsafe_options=True)
            == "refs"
        )
        run.assert_called_once_with(
            [Git.GIT_PYTHON_GIT_EXECUTABLE, "ls-remote", "--upload-pack=helper", "ext::helper"],
            allow_unsafe_options=True,
        )


@pytest.mark.parametrize("name", ["ext::unused", "ext://unused", "custom::unused"])
def test_stale_refs_rejects_unsafe_remote_names(name):
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        with mock.patch.object(_backend, "dispatch", return_value="") as dispatch:
            with pytest.raises(UnsafeProtocolError):
                _ = Remote(repo, name).stale_refs
            dispatch.assert_not_called()


def test_stale_refs_protocol_opt_in_for_configured_remote():
    with fixture_repo("command-guards.sh", "stale-local", write=False) as repo:
        remote = repo.remote("custom::local")
        with pytest.raises(UnsafeProtocolError):
            _ = remote.stale_refs
        assert [ref.path for ref in remote.get_stale_refs(allow_unsafe_protocols=True)] == ["refs/remotes/local/stale"]


@pytest.mark.parametrize(
    "args",
    [
        ("prune", "--dry-run", "--"),
        ("-v", "show", "--"),
        ("show", "--end-of-options", "-n"),
        ("set-head", "--auto", "--"),
        ("set-head", "-a", "--"),
        ("set-head", "--aut", "--"),
    ],
)
def test_git_remote_checks_protocols_for_ref_queries(args):
    git = Git()
    with mock.patch.object(Git, "execute", return_value="") as run:
        with pytest.raises(UnsafeProtocolError):
            git.remote(*args, "ext::unused")
        run.assert_not_called()

        git.remote(*args, "origin")
        git.remote(*args, "ext::unused", allow_unsafe_protocols=True)
        assert [call.args[0] for call in run.call_args_list] == [
            [Git.GIT_PYTHON_GIT_EXECUTABLE, "remote", *args, name] for name in ("origin", "ext::unused")
        ]


@pytest.mark.parametrize(
    "args",
    [
        ("show", "-n", "--", "custom::unused"),
        ("show", "-nn", "--", "custom::unused"),
        ("set-head", "--delete", "--", "custom::unused"),
        ("set-head", "--", "custom::unused", "main"),
        ("set-head", "-a", "--no-aut", "--", "custom::unused", "main"),
    ],
)
def test_git_remote_preserves_local_only_operations(args):
    with mock.patch.object(Git, "execute", return_value="") as run:
        Git().remote(*args)
        run.assert_called_once_with([Git.GIT_PYTHON_GIT_EXECUTABLE, "remote", *args])


@pytest.mark.parametrize(
    "method, args, error",
    [
        ("remote", ("prune", "--", "ext::unused"), UnsafeProtocolError),
        ("ls_remote", ("ext::unused",), UnsafeProtocolError),
        ("diff", ("--output=unused",), UnsafeOptionError),
    ],
)
def test_rejected_command_consumes_one_shot_options(method, args, error):
    git = Git()(C="unused")
    with mock.patch.object(Git, "execute", return_value="") as run:
        with pytest.raises(error):
            getattr(git, method)(*args)
        run.assert_not_called()

        git.version()
        run.assert_called_once_with([Git.GIT_PYTHON_GIT_EXECUTABLE, "version"])


@pytest.mark.parametrize("method", ["fetch", "pull", "push"])
@pytest.mark.parametrize("allow_unsafe_options", [False, True])
@pytest.mark.parametrize(
    "name, kwargs",
    [
        ("origin", {"q": "ext::helper"}),
        ("origin", {"q": "ext://helper"}),
        ("origin", {"q": [True, "ext::helper"]}),
        ("origin", {"q": (None, False, True, "custom::address")}),
        ("origin", {"-": "ext::helper"}),
        ("ext::helper", {}),
        ("ext://helper", {}),
    ],
)
def test_remote_protocol_guards_check_rendered_operands(tmp_path, method, allow_unsafe_options, name, kwargs):
    with fixture_repo("command-guards.sh", "empty", write=True) as repo:
        remote = Remote(repo, name)
        with mock.patch.object(Git, "execute", side_effect=AssertionError("Git must not run")) as run:
            with pytest.raises(UnsafeProtocolError):
                getattr(remote, method)("HEAD", allow_unsafe_options=allow_unsafe_options, **kwargs)
            run.assert_not_called()


@pytest.mark.parametrize("method", ["fetch", "pull", "push"])
@pytest.mark.parametrize(
    "kwargs, token",
    [
        ({"q": True}, "-q"),
        ({"q": [None, False, True]}, "-q"),
        ({"q": "https://[::1]/repo.git"}, "https://[::1]/repo.git"),
        ({"o": "ext::literal", "split_single_char_options": False}, "-oext::literal"),
        ({"server_option": "ext::literal"}, "--server-option=ext::literal"),
    ],
)
def test_remote_protocol_guards_preserve_safe_rendered_arguments(tmp_path, method, kwargs, token):
    with fixture_repo("command-guards.sh", "empty", write=True) as repo:
        repo.git.version_info
        remote = Remote(repo, "origin")
        error = GitCommandError("captured command", 128)
        with mock.patch.object(Git, "execute", side_effect=error) as run:
            with pytest.raises(GitCommandError) as raised:
                getattr(remote, method)("HEAD", **kwargs)
            assert raised.value is error
            run.assert_called_once()
            argv = run.call_args[0][0]
            assert token in argv
            assert argv[-3:] == ["--", "origin", "HEAD"]


@pytest.mark.parametrize("method", ["fetch", "pull", "push"])
def test_remote_protocol_and_option_opt_ins_are_independent(tmp_path, method):
    with fixture_repo("command-guards.sh", "empty", write=True) as repo:
        repo.git.version_info
        remote = Remote(repo, "origin")
        kwargs = {"q": "ext::helper"}
        option = "receive_pack" if method == "push" else "upload_pack"
        error = GitCommandError("captured command", 128)
        with mock.patch.object(Git, "execute", side_effect=error) as run:
            with pytest.raises(UnsafeOptionError):
                getattr(remote, method)("HEAD", allow_unsafe_protocols=True, **kwargs, **{option: "helper"})
            run.assert_not_called()

            with pytest.raises(GitCommandError) as raised:
                getattr(remote, method)("HEAD", allow_unsafe_protocols=True, **kwargs)
            assert raised.value is error
            run.assert_called_once()
            argv = run.call_args[0][0]
            assert argv[argv.index("-q") + 1] == "ext::helper"
            assert argv[-3:] == ["--", "origin", "HEAD"]
            assert not any(arg.startswith("--allow-unsafe") for arg in argv)


@pytest.mark.parametrize("kwargs", [{"upload_pack": True}, {"upload_p": True}, {"p": "--upload-pack"}])
def test_remote_update_checks_unsafe_options(kwargs):
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        remote = Remote(repo, "origin")
        with mock.patch.object(Git, "execute") as run:
            with pytest.raises(UnsafeOptionError, match="--upload-pack"):
                remote.update(**kwargs)
            run.assert_not_called()


@pytest.mark.parametrize(
    "kwargs, option",
    [({"prune": True}, "--prune"), ({"upload_pack": True, "allow_unsafe_options": True}, "--upload-pack")],
)
def test_remote_update_forwards_allowed_options(kwargs, option):
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        repo.git.version_info
        remote = Remote(repo, "origin")
        with mock.patch.object(Git, "execute") as run:
            assert remote.update(**kwargs) is remote
            run.assert_called_once()
            assert run.call_args.args[0][-4:] == ["update", option, "--", "origin"]


@pytest.mark.parametrize("verbose", ["ext::helper", "--upload-pack=helper"])
def test_fetch_verbose_cannot_introduce_operands_or_options(tmp_path, verbose):
    with fixture_repo("command-guards.sh", "empty", write=True) as repo:
        repo.git.version_info
        remote = Remote(repo, "origin")
        error = GitCommandError("captured command", 128)
        with mock.patch.object(Git, "execute", side_effect=error) as run:
            with pytest.raises(GitCommandError) as raised:
                remote.fetch("HEAD", verbose=verbose)
            assert raised.value is error
            run.assert_called_once()
            argv = run.call_args[0][0]
            assert argv[argv.index("fetch") :] == ["fetch", "-v", "--", "origin", "HEAD"]
            assert argv[:3] == [Git.GIT_PYTHON_GIT_EXECUTABLE, "--no-pager", "--no-optional-locks"]
            assert run.call_args.kwargs["shell"] is False


@pytest.mark.parametrize("allow_unsafe_options", [False, True])
@pytest.mark.parametrize(
    "revs, kwargs",
    [
        (("HEAD", "--output=unused"), {}),
        (("HEAD", ["--out=unused"]), {}),
        (("HEAD", "-ounused"), {}),
        (("HEAD", "HEAD"), {"output": "unused"}),
        (("HEAD", "HEAD"), {"out": "unused"}),
        (("HEAD", "HEAD"), {"o": "unused"}),
    ],
)
def test_merge_base_checks_unsafe_options(tmp_path, revs, kwargs, allow_unsafe_options):
    with fixture_repo("command-guards.sh", "test_merge_base_checks_unsafe_options", write=False) as repo:
        repo.git.version_info
        with mock.patch.object(Git, "execute", return_value="") as run:
            if allow_unsafe_options and kwargs:
                assert repo.merge_base(*revs, allow_unsafe_options=True, **kwargs) == []
                run.assert_called_once()
                assert "--allow-unsafe-options" not in run.call_args[0][0]
            else:
                with pytest.raises(UnsafeOptionError):
                    repo.merge_base(*revs, **kwargs)
                run.assert_not_called()


@pytest.mark.parametrize("executable", [None, Git.GIT_PYTHON_GIT_EXECUTABLE])
@pytest.mark.parametrize("invocation", ["git-diff", "git-diff.exe"])
def test_git_execute_checks_dashed_git_subcommands(executable, invocation):
    command = [str(Path("bin") / invocation), "--stat"]
    blocked = UnsafeOptionError("blocked by test guard")
    with mock.patch.object(Git, "_check_command_options", side_effect=blocked) as check:
        with mock.patch("git.cmd.safer_popen", side_effect=AssertionError("Git must not run")) as popen:
            with pytest.raises(UnsafeOptionError, match="blocked by test guard"):
                Git().execute(command, executable=executable)
            check.assert_called_once_with("diff", ["--stat"])
            popen.assert_not_called()


@pytest.mark.parametrize("status", [-9, 2, 128, 129])
def test_merge_base_propagates_errors(tmp_path, status):
    with fixture_repo("command-guards.sh", "test_merge_base_propagates_errors", write=False) as repo:
        repo.git.version_info
        error = GitCommandError("git merge-base", status)
        with mock.patch.object(Git, "execute", side_effect=error):
            with pytest.raises(GitCommandError) as raised:
                repo.merge_base("HEAD", "HEAD")
            assert raised.value is error


def test_merge_base_distinguishes_unrelated_history_from_invalid_options(tmp_path):
    with fixture_repo(
        "command-guards.sh", "test_merge_base_distinguishes_unrelated_history_from_invalid_options", write=False
    ) as repo:
        first = repo.head.commit
        second = repo.heads.second.commit
        assert repo.merge_base(first, first) == [first]
        assert repo.merge_base(first, second) == []
        with pytest.raises(GitCommandError) as raised:
            repo.merge_base(first, second, invalid_option=True)
        assert raised.value.status == 129


@pytest.mark.parametrize("allow_unsafe_options", [False, True])
@pytest.mark.parametrize("option", ["pathspec_from_file", "pathspec-from-file", "pathspec_from"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_move_checks_unsafe_options(tmp_path, option, dry_run, allow_unsafe_options):
    with fixture_repo("command-guards.sh", "test_move_checks_unsafe_options", write=True) as repo:
        repo.git.version_info
        with mock.patch.object(Git, "execute", return_value="Renaming source to destination\n") as run:
            kwargs = {option: "unused", "dry_run": dry_run}
            if allow_unsafe_options:
                assert repo.index.move(["source", "destination"], True, allow_unsafe_options=True, **kwargs) == [
                    ("source", "destination")
                ]
                moves = [call for call in run.call_args_list if "mv" in call.args[0]]
                assert len(moves) == (1 if dry_run else 2)
                for call in moves:
                    argv = call[0][0]
                    assert "-k" in argv
                    assert f"--{option.replace('_', '-')}=unused" in argv
                    assert "--allow-unsafe-options" not in argv
                    assert argv[-3:] == ["--", "source", "destination"]
            else:
                with pytest.raises(UnsafeOptionError):
                    repo.index.move(["source", "destination"], **kwargs)
                run.assert_not_called()


@pytest.mark.parametrize("helper", ["ext-diff", "textconv"])
def test_diff_helpers_require_opt_in(helper):
    with fixture_repo("command-guards.sh", "empty", write=False) as repo:
        with mock.patch.object(Git, "execute", return_value="") as execute:
            with pytest.raises(UnsafeOptionError, match=f"--{helper}"):
                repo.git.diff(f"--{helper}")
            execute.assert_not_called()

            repo.git.diff(f"--no-{helper}")
            execute.assert_called_once()
            assert execute.call_args.args[0][-2:] == ["diff", f"--no-{helper}"]

            execute.reset_mock()
            repo.git.diff(f"--{helper}", allow_unsafe_options=True)
            execute.assert_called_once()
            assert execute.call_args.args[0][-2:] == ["diff", f"--{helper}"]


@pytest.mark.parametrize("method", ["diff", "log", "show"])
@pytest.mark.parametrize("option", ["--src-prefix", "--dst-prefix", "--line-prefix", "-S", "-G"])
def test_diff_options_consume_split_values(method, option):
    value = "--output=literal-value"
    invoke = getattr(Git(), method)
    with mock.patch.object(Git, "execute", return_value="") as execute:
        invoke(option, value)
        execute.assert_called_once()
        assert execute.call_args.args[0][-3:] == [method, option, value]

        execute.reset_mock()
        with pytest.raises(UnsafeOptionError, match="--output"):
            invoke(option, value, "--output")
        execute.assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        ("--file", "unused"),
        ("-F", "unused"),
        ("-qF", "unused"),
        ("--template", "unused"),
        ("-t", "unused"),
        ("--gpg-sign",),
        ("-S",),
        ("--edit",),
        ("-e",),
        ("--reedit-message", "HEAD"),
        ("-c", "HEAD"),
        ("--trailer", "Reviewed-by: Example"),
    ],
)
def test_commit_options_require_opt_in(args):
    git = Git()
    with mock.patch("git.cmd.safer_popen", side_effect=AssertionError("Git must not run")) as popen:
        with pytest.raises(UnsafeOptionError):
            git.execute([Git.GIT_PYTHON_GIT_EXECUTABLE, "commit", *args])
        popen.assert_not_called()

    with mock.patch.object(Git, "execute", return_value="") as execute:
        with pytest.raises(UnsafeOptionError):
            git.commit(*args)
        execute.assert_not_called()
        git.commit(*args, allow_unsafe_options=True)
        execute.assert_called_once()
        assert execute.call_args.args[0][1:] == ["commit", *args]


def test_commit_preserves_option_shaped_message_and_disabling_flags():
    args = ("--allow-empty", "--message", "--gpg-sign", "--no-gpg-sign", "--no-edit")
    with mock.patch.object(Git, "execute", return_value="") as execute:
        Git().commit(*args)
        execute.assert_called_once()
        assert execute.call_args.args[0][1:] == ["commit", *args]
