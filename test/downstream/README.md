# Downstream compatibility

The [October 22–23, 2026 audit](audit.md) summarizes **115 projects**, beginning
with known incompatibilities and retaining each project's release, results and
coverage limits. It covers every identified current declared consumer in the
September snapshot's top 15,000 distributions, plus known Git-focused users.
This is not a strict popularity ranking or proof of complete application coverage.
The runner below automates five CI profiles; it is not the complete audit inventory.

Run released projects' GitPython-related tests against this checkout with
[uv](https://docs.astral.sh/uv/) and Git 2.52 or newer:

```sh
uv run test/downstream/run.py bandit
uv run test/downstream/run.py bandit --backend gix
uv run test/downstream/run.py bandit --version 1.9.4
for backend in gix cli; do
    for project in langchain mlflow bandit swebench datahub; do
        uv run test/downstream/run.py "$project" --backend "$backend"
    done
done
```

The default resolves the latest release from PyPI each time. `--version` reproduces
a release; `--python` selects the test interpreter (default: 3.12), including an
existing interpreter's path. `--backend` selects `cli` (the default) or `gix`.
The runner creates a fresh environment and installs this editable checkout,
including the official GixPython release for `gix.testtools` on both backends.
It sets `GIT_PYTHON_BACKEND` from `--backend` and verifies
both the imported checkout and the selected backend before testing, and records
the backend in `result.json` and the default work-directory name. Starting the
runner from a Gix environment alone does not select Gix in the isolated test
environment. Upstream test files are not modified.

Source, the environment, frozen requirements, JUnit results, and release provenance
are retained under `.cache/downstream/`. `--work-dir PATH` uses a new directory
elsewhere. Delete retained directories when no longer needed. PyPI source archives
are verified against their published SHA-256 digest and extracted with Python's
safe data filter. Each run uses a private Git configuration, including an identity
and the `master` initial branch expected by upstream fixtures. Inherited Git
settings, pytest options/plugins, and Python import paths are cleared before
setup and testing. Select a different Git executable by putting its directory
first on `PATH`.

## Automated CI profiles

These five profiles use current runtime users, including optional end-user features,
ranked by September 2026 PyPI distribution downloads. Development, documentation,
and test-only dependencies are excluded. Downloads are not unique installations.

| Project | Distribution downloads | Last tested release | Selected coverage |
| --- | ---: | --- | --- |
| LangChain Community | 27,882,881 | 0.4.2 | 2 upstream GitLoader tests: real clones, commits, checkout, tree traversal, ignored paths, and remote validation |
| MLflow (`mlflow-skinny`) | 25,850,354 | 3.17.2 | 53 unique upstream repository/project/model-versioning, Git context and credential-redaction cases in the expanded audit |
| Bandit | 24,935,372 | 1.9.4 | 12 upstream baseline CLI tests: real repository creation, commits, branches, resets, discovery, and dirty state |
| SWE-bench | 22,942,741 | 5.0.2 | 4 supplemental integration cases for `AutoContextManager`; no upstream tests cover its GitPython callers |
| DataHub (`acryl-datahub`) | 5,019,402 | 1.7.0.16 | 8 upstream tests passed, 1 credential-dependent skip: clone/checkout, SSH timeout, exception/redaction contracts, configuration and ODCS sourcing |

The runner automates the original selections. The linked audit broadens MLflow
with `tests/projects/test_utils.py` and DataHub with its ODCS Git sourcing test.

GitHub Actions runs each profile with both backends as a non-blocking consumer
check. Consumer jobs run without access to GitHub Actions caches. Each failed
consumer posts a warning and job summary. A read-only job summarizes failures
and timeouts on all PRs, including forks and Dependabot PRs. A separate
publisher attaches a `Consumer compatibility` check to the commit tested by
Actions. It reports a neutral conclusion with links to failed or incomplete
jobs. On same-repository PRs other than Dependabot's, the publisher opens one
file-level review thread on failure and updates that thread on later runs.

Source: [top-pypi-packages](https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json),
snapshot updated **2026-10-01 12:40:51 UTC**. Its
[ClickHouse query](https://github.com/hugovk/top-pypi-packages/blob/main/clickhouse.py)
covers the previous calendar month. Current metadata for the top 5,000
distributions was checked, together with known runtime integrations.
Streamlit and W&B are excluded because their latest releases removed GitPython.
The next eligible declared consumer is `dlt` (5,002,981 downloads); LangChain's
current runtime integration places it in the selected five instead.

LangChain Community's published `GitLoader` integration uses GitPython at runtime
and asks users to install it manually. It qualifies as a current user even though
GitPython is absent from its package dependency metadata. Its upstream
`--only-extended` option ensures missing integration dependencies fail collection
instead of silently skipping the GitLoader tests. These tests use local fixtures.

Bandit's GitPython dependency belongs to its user-facing `baseline` extra.
Two selected tests mock error paths; the others use real repositories.

MLflow is counted once, using its largest consuming distribution,
`mlflow-skinny`, without adding overlapping distribution counts. The tests install
the matching full `mlflow` release because upstream global fixtures import its
server and SQLite tracking support. Selected cases cover branches, fetches,
checkout, invalid versions, Git context, remote URLs, Python subprocesses, dirty
repositories, and staged/unstaged model-versioning diffs.
Some tests clone the public `mlflow/mlflow-example` repository or start a localhost
HTTP server. `CI` and `GITHUB_ACTIONS` are unset only for downstream setup/tests:
upstream autouse fixtures otherwise build wheels and modify conda environments.
No model downloads, cloud credentials, or external tracking server are needed.
CLI examples that train models or need private SSH credentials are excluded.

SWE-bench 5.0.2 ships no upstream tests for its GitPython inference helpers and
has no corresponding Git release tag. Its profile installs the verified PyPI
source archive without unrelated ML dependencies, then imports the real upstream
`AutoContextManager` with `chardet` and GitPython. Our explicitly labeled
[supplemental check](checks/swebench.py) exercises local cloning, commit checkout,
reset, untracked-file cleanup, directory restoration, and clone reuse across
SHA-1/SHA-256 and files/reftable. Git URL rewriting routes the ordinary upstream
URL to a local fixture; `GIT_ALLOW_PROTOCOL=file` prevents network access during
the test. No upstream code, imported modules, or GitPython calls are mocked.
The separate BM25 retrieval helpers require Java/Pyserini and are not covered.
The supplemental filename is intentionally excluded from GitPython's normal test
collection; the runner selects it explicitly with importlib mode to avoid
shadowing the upstream `swebench` package.

DataHub uses GitPython in its `looker`, `lookml`, and `odcs` runtime extras.
Patch-release tags come from `acryldata/datahub`, although its package metadata
links to a different repository. The Git integration file runs without unrelated
SQL/docker conftests; telemetry is disabled explicitly. It clones a public GitLab
fixture and checks out a fixed commit, exercises a real localhost SSH timeout,
and checks exception handling, password redaction, and URL/branch configuration.
The private SSH-clone test retains its upstream skip: the runner removes its
credential variable and needs no private credentials. `ssh`, public GitLab
access, and local TCP sockets are needed for the selected tests.

CI runs all five projects against the latest release with both CLI and Gix
backends, for ten independent jobs. A backend mismatch or a run in which no
test passes fails the job, including when all selected tests are skipped.
Test dependency ranges only supply the upstream test harness; they do not pin
the dependent's release.
