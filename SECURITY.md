# Security Policy

## Supported Versions

Only the latest version of GitPython can receive security updates. If a vulnerability is discovered, a fix can be issued in a new release.

| Version | Supported          |
| ------- | ------------------ |
| 3.x.x   | :white_check_mark: |
| < 3.0   | :x:                |

## Threat Model

GitPython inherits its threat model directly from Git. The trust boundaries in
[Git's security documentation](https://github.com/git/git/blob/master/Documentation/git.adoc#security)
apply to both the CLI and Gix backends:

- **Repository content may be untrusted.** Cloning an untrusted repository and
  inspecting its history are supported operations. A clone creates local
  repository metadata without copying the source repository's configuration or
  hooks. Tracked files, including `.gitmodules`, remain untrusted input.
- **Local repository metadata must be trusted.** Running commands in an
  attacker-supplied `.git` directory, bare repository, or surrounding worktree is
  unsafe: configuration and hooks can execute commands. This includes repositories
  received in archives or copied directories. Owning the extracted files or listing
  a repository in `safe.directory` does not make its contents trustworthy.
- **Repository paths are not a sandbox.** Git supports metadata and working trees
  in [separate locations](https://github.com/git/git/blob/master/Documentation/git-clone.adoc),
  including metadata reached through gitfiles or symlinks.
  GitPython does not promise that all filesystem access stays within a checkout
  or `.git` directory. Paths supplied by untrusted repository content must still
  receive Git's intended protections.

For an untrusted repository directory, Git recommends obtaining a clean copy with
`git clone --no-local` before running other commands. Serving the source through
`git-upload-pack` still has an attack surface; Git recommends using an
unprivileged user for additional isolation. See
[Git's `git-upload-pack` security guidance](https://github.com/git/git/blob/master/Documentation/git-upload-pack.adoc#security).

### Caller-supplied commands and options

GitPython is responsible for validating all named parameters of its higher-level
methods according to their documented purpose, whether callers pass values
positionally or by keyword. For example, an untrusted branch name or clone URL
must not be interpreted as a Git option. Please report violations of this
boundary or of the protections for untrusted repository content, even if Git
itself is also affected.

Applications must choose which Git options and process settings to use,
including any environment overrides. Letting untrusted users supply these
settings is outside the threat model, including through extra keyword arguments
on higher-level methods. The unsafe-option checks reject some known options
but can be bypassed even when `allow_unsafe_options` is `False`. Where
supported, `allow_unsafe_options=True` skips the checks entirely.

Direct calls to `git.cmd.Git`, including `repo.git` subcommands and
`Git.execute()`, are outside GitPython's threat model. Callers must control the
command and all arguments and follow Git's syntax for the selected subcommand.

## Reporting a Vulnerability

Please report private portions of a vulnerability to <https://github.com/gitpython-developers/GitPython/security/advisories/new>. Doing so helps to receive updates and collaborate on the matter, without disclosing it publicly right away.

Vulnerabilities in GitPython's dependencies [gitdb](https://github.com/gitpython-developers/gitdb/blob/master/SECURITY.md) or [smmap](https://github.com/gitpython-developers/smmap/blob/master/SECURITY.md), which primarily exist to support GitPython, can be reported here as well, at that same link. The affected package (`GitPython`, `gitdb`, or `smmap`) can be included in the report, if known.
