# `mdinfra`

Guidance for coding agents working in this repository. Read this together with
the user-level `AGENTS.md`, which takes precedence where the two overlap.

## Product

Resources for use with [pyinfra](https://pyinfra.com)

## Stack

- Python ≥3.14
- `uv` for dependency management, no `pip` / `requirements.txt`.

## Project Structure

```raw
./
├── src/mdinfra/         # package
├── src/mdinfra/contexts # host-local policy contexts
├── src/mdinfra/deploys  # deployments
├── src/mdinfra/facts   # facts
├── tests/              # pytest test suite
├── tests/deploys       # deploy tests
├── tests/facts         # facts tests
├── pyproject.toml      # project metadata & tool config
├── .editorconfig       # common editor configuration
├── .gitignore          # Git ignore file
└── .pre-commit-config.yaml  # `pre-commit` configuration
```

## Deploy Requests

If the request says “deploy `<module>.<function>(name="<name>")`”, put the
function in `src/mdinfra/deploys/<module>.py`. Use `@deploy(name="<name>")` to
name the Pyinfra deploy. For example, `sudo.ensure(name="sudo")` means
`@deploy(name="sudo")` on `ensure` in `src/mdinfra/deploys/sudo.py`.

## nftables integration

If a service needs host firewall rules, register them in its deploy with
`Firewall.allow_port()` or `Firewall.register_fragment()`. Use
`firewall.template_context` for the table and chain names in runtime helpers.

If a policy load clears service state, install a root-owned recovery executable
under the service’s mdinfra libexec directory. Register it once with
`firewall.on_reload("example.service", callback="/absolute/path")`. The firewall
context owns the systemd units and runs the same callback on deploy and after
successful systemd policy loads. Do not write a separate nftables drop-in or
propagate systemd reloads to service units.

The callback receives `managed` or `full` as its first argument. Restore
membership in the host firewall’s sets in either mode. If `full` deletes the
service’s own rules, rebuild them before restoring membership. Restart the
daemon only if it needs a restart to rebuild its rules. The baseline omits
service sets, so tolerate their absence. Keep any hooks that track service
events separate from the reload registration.

## Paths on target hosts

Put configuration in service-specific locations under `/etc`. For other files
that mdinfra owns, put component names below `mdinfra`, not in sibling
directories named `mdinfra-<component>`:

- Private executables: `/usr/local/libexec/mdinfra/<component>`
- Persistent state: `/var/lib/mdinfra/<component>`
- Logs: `/var/log/mdinfra/<component>`
- Cache files: `/var/cache/mdinfra/<component>`
- Runtime files: `/run/mdinfra/<component>`

Use the component name as a directory when it has several files. Build paths
from the shared roots in `src/mdinfra/constants.py`. Pass the paths to templates
instead of repeating them there. Update tests and documentation when a path
changes.

If a service looks for an integration file in a fixed location, use that
location. For example, put systemd units in `/etc/systemd/system` and libvirt
hooks in `/etc/libvirt/hooks`.

If a deploy places files in a directory that another deploy manages, manage only
those files. Never create or modify the directory, even indirectly through an
operation that creates missing parent directories. The deploy that owns the
directory must create it and manage its permissions and ownership.

## Setup & Build

- `uv add <dependency>` to add a dependency (never `uv pip`).
- `uv add --dev <dependency>` to add a development dependency.
- `uv sync` to create the environment and install the package.
- `uv build` for production wheels.
- `uv run <tool>` to run any tool (`pytest`, `mypy`, `ruff`, `bandit`).

## Quality Gates

| Gate     | Tool                            |
| -------- | ------------------------------- |
| Format   | `ruff format --diff`            |
| Lint     | `ruff check --show-fixes`       |
| Types    | `mypy .`                        |
| Security | `bandit -c pyproject.toml -r .` |
| Tests    | `pytest`                        |

All gates run via pre-commit hooks; only `pytest` needs a manual run (with
`uv run`).

The pre-commit config lives in `.pre-commit-config.yaml`.

A task is done only when docstrings, other comments, README, and manpage are
updated, and `uv run pytest` passes with 100% coverage.

### Mypy configuration

Set `warn_unreachable = true`.

Set `ignore_missing_imports = true` for module `ipdb`.

Run `uv run --locked mypy .` in the pre-commit hook to check the whole project
with the dependencies in `uv.lock`.

### Coverage

```toml
exclude_also = [
  'def __repr__',
  'if TYPE_CHECKING:',
  'class .*\bProtocol\):',
  '@overload',
  '@(abc\.)?abstractmethod',
  'raise NotImplementedError',
  'raise AssertionError',
]
```

### Bandit

Skip `assert_used` for test files.

## Documentation

Write the README and other user documentation for a fresh deployment of the
current code. When behaviour changes, update the instructions in place. State
what to use, not what it replaces.

Do not add migration steps, obsolete options or paths, comparisons with past
behaviour, or notes about the task that introduced a change. Keep such material
out of the README. If the user explicitly requests migration notes, put them in
a separate document.

## Git Workflow

Each task goes on a **separate feature branch** created from `main`:

```sh
git checkout main
git checkout -b feature/<short-name>
```

Never commit to `main`.

Always bundle commits which update the tests, change the code, and reflect the
new behaviour in all documentation, docstrings, and comments. Do not split a
change's tests, code, or documentation across separate commits.

Scope-prefixed messages (e.g. `docs:`, `ci:`, `deploy:`) commit messages, not
Conventional Commits.

While a feature branch has not been merged into `main`, related follow-up work
(bugfixes, tweaks) should be appended to the appropriate feature branch. If it
is not clear to you what branch to use, let me choose from a list of
possibilities.

## Coding Conventions

- Google-style docstrings on every public function.
- Strict formatting according to Ruff;
  - Prefer test D211 over D203.
  - Prefer test D213 over D212.
- Type hints everywhere (use `| None` / `list[X]` / `dict[K, V]`).
- Relative imports within the package (`from .foo import bar`).
- Module-level imports preferred; inline imports only for tests, otherwise with
  approval; Select Ruff test "PLC0415" except for tests.
- EAFP: catch exceptions instead of pre-checking.
- `pathlib` over `os.path`; f-strings over `%` / `.format()`.
- Use comprehensions, generators, decorators where they fit.

## Test Conventions

- 100% line + branch coverage goal. `# pragma: no cover` only on defensive
  branches that cannot be triggered (document why).
- Red / green: write the test, make it pass, keep it green.
- Prefer behaviour-based assertions over introspection of private attributes.
- Deterministic fixtures (factories / `tmp_path` / `CliRunner`).
- `pytest.mark.xfail` instead of commenting out a failing test.
- Run affected tests before the full suite.

## Text encoding

- Write typographic characters directly as UTF-8 (for example ’ “ ” – — é © …),
  not as HTML/XML entities or numeric references such as `&#8217;`, `&#x2019;`,
  or `&rsquo;`.
- Use escaping only where the target syntax requires it, such as `&`, `<`, and
  `>` inside HTML or XML markup, or where a format explicitly needs ASCII.
  - Save all text files as UTF-8.

## Ignore

Treat everything in `.gitignore` as off-limits to read or edit. On top of that,
never open:

- Secrets and `.env` files
- Large data files unrelated to the current task
- Vendored or generated code
