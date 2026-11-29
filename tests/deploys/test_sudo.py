"""Exercise the sudoers context and its staged publication in an isolated tree."""

import re
import shutil
import subprocess  # nosec B404
import sys
from collections.abc import Callable
from pathlib import Path
from shlex import quote
from typing import Any, cast

import pytest
from pyinfra.api.command import StringCommand
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput, OutputLine
from pyinfra.operations import server

from mdinfra.contexts.sudoers import Sudoers
from mdinfra.sudoers import SudoConfig

RESPONSES = {"fake_responses": {"uname -n": "target.example.org", "uname -s": "Linux"}}


def _default_policy() -> None:
    with Sudoers():
        pass


def _commands(host: Host) -> list[str]:
    return cast(FakeConnector, host.connector).executed_commands


def _policy(host: Host) -> str:
    return next(command for command in _commands(host) if command.startswith("set -eu"))


@pytest.fixture
def etc(tmp_path: Path) -> Path:
    """Provide an empty stand-in for the target's /etc."""
    path = tmp_path / "etc"
    path.mkdir()
    return path


def _publish(
    host: Host,
    etc: Path,
    *,
    visudo: str | None = None,
    reject: str = "",
    mode: str = "apply",
) -> subprocess.CompletedProcess[str]:
    # Use the current user's UID and GID instead of root's in the sandbox.
    commands = """
install() { shift 5; command install -d "$@"; }
chown() { :; }
stat() {
  if [ "$1" = '-Lc' ]; then
    command stat "$@"
  else
    printf '0:0:%s\\n' "$(command stat -c '%a' -- "$4")"
  fi
}
"""
    if visudo is None:
        commands += f"""
visudo() {{
  for arg do :; done
  file=${{arg#--file=}}
  name=${{file##*/}}
  printf '%s\\n' "$name" >> {quote(str(etc.parent / "checks"))}
  [ "$name" != {quote(reject)} ]
}}
"""
    script = (
        _policy(host)
        .replace("etc=/etc\n", f"etc={quote(str(etc))}\n", 1)
        .replace("/usr/sbin/visudo ", f"{quote(visudo or 'visudo')} ")
    )
    # Run the project-generated script against the isolated tree only.
    return subprocess.run(  # nosec B603, B607
        ["sh", "-c", commands + script, "sh", mode],
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )


def test_cli_groups_host_policies_and_reports_changes(tmp_path: Path) -> None:
    """Report each host under the same operation even if its policy differs."""
    inventory = tmp_path / "inventory.py"
    inventory.write_text(
        "hosts = [\n"
        '    (f"@fake/{name}", {"fake_delay": 0, "fake_delay_jitter": 0,\n'
        '     "fake_responses": {"uname -n": f"{name}.example.org",\n'
        '                        "uname -s": "Linux", "id -u": "0",\n'
        '                        "sudoers-current": "sudoers-current"\n'
        '                        if name == "current" else ""}})\n'
        '    for name in ("current", "changed")\n'
        "]\n",
        encoding="utf-8",
    )
    deploy = tmp_path / "deploy.py"
    deploy.write_text(
        "from mdinfra.contexts.sudoers import Sudoers\nwith Sudoers():\n    pass\n",
        encoding="utf-8",
    )
    result = subprocess.run(  # nosec B603 -- fixed executable and temporary inputs
        [
            str(Path(sys.executable).with_name("pyinfra")),
            str(inventory),
            str(deploy),
            "--yes",
        ],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    output = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", result.stderr)
    operation = "--> Starting operation: sudoers | Validate and install sudoers"
    assert output.count(operation) == 1, output
    policy_output = output.split(operation, 1)[1].split("--> Starting operation:", 1)[0]
    assert re.search(r"\[@fake/current\]\s+No changes", policy_output), policy_output
    assert re.search(r"\[@fake/changed\]\s+Success", policy_output), policy_output
    assert "Skipped" not in policy_output


def test_current_policy_is_checked_but_not_published(
    state: State,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Plan without validation, then validate without publishing during execution."""
    run_shell = FakeConnector.run_shell_command
    modes: list[str] = []

    def run(
        connector: FakeConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if "sudoers-current" in str(command):
            mode = str(command).split(" >/dev/null 2>&1;", 1)[0].rsplit(maxsplit=1)[1]
            modes.append(mode)
            assert kwargs["_sudo"] is True
            return True, CommandOutput([OutputLine("stdout", "sudoers-current")])
        return run_shell(connector, command, **kwargs)

    monkeypatch.setattr(FakeConnector, "run_shell_command", run)
    add_deploy(state, _default_policy)
    run_ops(state)
    assert modes == ["plan", "check"]
    assert f"{host.print_prefix}No changes" in caplog.messages
    assert not any(command.startswith("set -eu") for command in _commands(host))


@pytest.mark.parametrize("uid", ["0", "1000"])
def test_installs_as_root_or_uses_sudo(
    state: State, monkeypatch: pytest.MonkeyPatch, uid: str
) -> None:
    """A direct root connection does not need sudo to install the package."""
    run_shell = FakeConnector.run_shell_command
    used_sudo: list[bool] = []

    def run(
        connector: FakeConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if str(command) == "id -u":
            return True, CommandOutput([OutputLine("stdout", uid)])
        if " install sudo" in str(command) or str(command).startswith("set -eu"):
            used_sudo.append(kwargs["_sudo"])
        return run_shell(connector, command, **kwargs)

    monkeypatch.setattr(FakeConnector, "run_shell_command", run)
    add_deploy(state, _default_policy)
    run_ops(state)
    assert used_sudo == [uid != "0", uid != "0"]


def test_defaults_and_purge(state: State, host: Host, etc: Path) -> None:
    """Install the supplied policy defaults and purge only unmanaged entries."""
    managed = etc / "sudoers.d"
    managed.mkdir()
    local = etc / "sudoers.local.d"
    local.mkdir(mode=0o750)
    local_rule = local / "local"
    local_rule.write_text("# local rules\n", encoding="utf-8")
    for filename in ("00-sudogroup", "unmanaged", ".hidden", "..backup"):
        (managed / filename).touch()
    (managed / "stale-link").symlink_to(local_rule)
    (managed / "nested").mkdir()
    (managed / "linked-directory").symlink_to(local)
    (managed / "01-mdinfra").symlink_to(local_rule)

    add_deploy(state, _default_policy)
    run_ops(state)
    assert any(" install sudo" in command for command in _commands(host))
    assert all("groupadd" not in command for command in _commands(host))
    result = _publish(host, etc)
    assert result.returncode == 0, result.stderr
    assert {path.name for path in managed.iterdir()} == {
        "00-defaults",
        "00-root_may_sudo",
        "01-mdinfra",
        "README",
        "nested",
    }
    for path in managed.iterdir():
        if path.is_file():
            assert path.read_text().startswith("# Managed by mdinfra\n")
    assert (managed / "00-defaults").read_text() == (
        "# Managed by mdinfra\n"
        'Host_Alias LOCALHOST = "localhost", "target.example.org", "target"\n\n'
        "Defaults env_reset\n"
        "Defaults !mail_badpass\n"
        'Defaults secure_path="/usr/local/sbin:/usr/local/bin:'
        '/usr/sbin:/usr/bin:/sbin:/bin"\n'
        "Defaults !lecture\n"
        "Defaults ignore_dot\n"
        'Defaults listpw="always"\n'
        "Defaults insults\n"
        "Defaults requiretty\n"
        "Defaults tty_tickets\n"
        "Defaults passwd_tries=1\n"
        'Defaults passprompt="[sudo] %p@%H\'s password: "\n'
        "Defaults use_pty\n"
    )
    main = etc / "sudoers"
    assert main.read_text() == (
        f"# Managed by mdinfra\n@includedir {managed}\n@includedir {local}\n"
    )
    assert main.stat().st_mode & 0o777 == 0o660
    assert (managed / "01-mdinfra").stat().st_mode & 0o777 == 0o440
    assert not (managed / "01-mdinfra").is_symlink()
    assert (managed / "01-mdinfra").read_text() == (
        "# Managed by mdinfra\n"
        "Defaults:mdinfra !requiretty\nmdinfra LOCALHOST = (ALL:ALL) NOPASSWD: ALL\n"
    )
    assert local_rule.read_text() == "# local rules\n"
    assert (etc.parent / "checks").read_text().splitlines() == [
        "00-defaults",
        "00-root_may_sudo",
        "01-mdinfra",
        "README",
        "check",
    ]
    previous_inode = main.stat().st_ino
    result = _publish(host, etc)
    assert result.returncode == 0, result.stderr
    assert main.stat().st_ino == previous_inode
    assert not list(etc.glob(".mdinfra-sudo.*"))


@pytest.mark.parametrize(
    "drift", ["stale", "file-mode", "directory-mode", "main", "local"]
)
def test_policy_probe_checks_live_state(
    state: State, host: Host, etc: Path, drift: str
) -> None:
    """Treat stale entries, metadata and missing files as changes without writing."""
    add_deploy(state, _default_policy)
    run_ops(state)
    assert _publish(host, etc).returncode == 0
    managed = etc / "sudoers.d"
    checks = etc.parent / "checks"
    checks.unlink()
    assert _publish(host, etc, mode="plan").returncode == 0
    assert not checks.exists()
    assert _publish(host, etc, mode="check").returncode == 0
    assert checks.read_text().splitlines()[-1] == "check"
    assert _publish(host, etc, mode="check", reject="check").returncode != 0

    match drift:
        case "stale":
            (managed / ".stale").symlink_to(etc / "missing")
        case "file-mode":
            (managed / "00-defaults").chmod(0o600)
        case "directory-mode":
            managed.chmod(0o755)
        case "main":
            (etc / "sudoers").write_text("# drift\n", encoding="utf-8")
        case "local":
            (etc / "sudoers.local.d").rmdir()

    checks.unlink()
    for mode in ("plan", "check"):
        assert _publish(host, etc, mode=mode).returncode != 0
    assert not checks.exists()
    assert _publish(host, etc).returncode == 0
    assert _publish(host, etc, mode="check").returncode == 0


def test_group_configuration_and_extension(
    state: State, host: Host, etc: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Render explicit settings and apply the policy after the body operations."""
    visudo = shutil.which("visudo", path="/usr/sbin:/sbin")
    templates = etc.parent / "templates"
    templates.mkdir()
    (templates / "extension.j2").write_text(
        "backup LOCALHOST = (root) {{ command }}\n", encoding="utf-8"
    )
    monkeypatch.chdir(etc.parent)

    def configure() -> None:
        with Sudoers(
            config=SudoConfig(
                env_reset=False,
                mail_badpass=True,
                passwd_tries=3,
                passprompt='[sudo] "password" \\ ',
                listpw="all",
            ),
            no_password_group="operators",
            username="automation",
        ) as rules:
            for _ in range(2):
                rules.register_fragment(
                    "10-backup",
                    template="extension.j2",
                    context={"command": "/usr/bin/true"},
                )
            server.shell(commands="configure-backup")

    add_deploy(state, configure)
    run_ops(state)
    commands = _commands(host)
    group = next(command for command in commands if "groupadd" in command)
    assert "operators" in group
    assert "--system" in group or "-r" in group
    assert commands.index("configure-backup") < commands.index(group)
    assert commands.index(group) < commands.index(_policy(host))
    result = _publish(host, etc, visudo=visudo)
    assert result.returncode == 0, result.stderr
    managed = etc / "sudoers.d"
    defaults = (managed / "00-defaults").read_text()
    for line in (
        "Defaults !env_reset",
        "Defaults mail_badpass",
        "Defaults passwd_tries=3",
        'Defaults passprompt="[sudo] \\"password\\" \\\\ "',
        'Defaults listpw="all"',
    ):
        assert line in defaults.splitlines()
    assert (managed / "00-sudogroup").read_text().splitlines()[2::3] == [
        "%sudo LOCALHOST = (ALL:ALL) PASSWD: ALL",
        "%operators LOCALHOST = (ALL:ALL) NOPASSWD: ALL",
    ]
    assert (managed / "01-mdinfra").read_text() == (
        "# Managed by mdinfra\n"
        "Defaults:automation !requiretty\n"
        "automation LOCALHOST = (ALL:ALL) NOPASSWD: ALL\n"
    )
    assert (
        managed / "10-backup"
    ).read_text() == "# Managed by mdinfra\nbackup LOCALHOST = (root) /usr/bin/true\n"
    assert (etc / "sudoers.local.d").is_dir()


@pytest.mark.parametrize("rejected_file", ["00-root_may_sudo", "check"])
def test_failed_validation_does_not_publish(
    state: State, host: Host, etc: Path, rejected_file: str
) -> None:
    """Leave the main file and unmanaged entries alone if any check fails."""
    managed = etc / "sudoers.d"
    managed.mkdir()
    (managed / "unmanaged").touch()
    (etc / "sudoers").write_text("# original\n", encoding="utf-8")
    add_deploy(state, _default_policy)
    run_ops(state)

    result = _publish(host, etc, reject=rejected_file)
    assert result.returncode != 0
    assert (etc / "sudoers").read_text() == "# original\n"
    assert list(managed.iterdir()) == [managed / "unmanaged"]
    assert not (etc / "sudoers.local.d").exists()
    assert not list(etc.glob(".mdinfra-sudo.*"))


def test_validates_local_rules_with_real_visudo(
    state: State, host: Host, etc: Path
) -> None:
    """Reject a local alias that conflicts with a managed alias."""
    visudo = shutil.which("visudo", path="/usr/sbin:/sbin")
    if visudo is None:
        pytest.skip("visudo is not installed")
    local = etc / "sudoers.local.d"
    local.mkdir(mode=0o750)
    (local / "local").write_text("Host_Alias LOCALHOST = localhost\n", encoding="utf-8")
    add_deploy(state, _default_policy)
    run_ops(state)

    result = _publish(host, etc, visudo=visudo)
    assert result.returncode != 0
    assert "LOCALHOST" in result.stderr
    assert not (etc / "sudoers").exists()
    assert not (etc / "sudoers.d").exists()


def test_refuses_writable_local_directory(state: State, host: Host, etc: Path) -> None:
    """Do not publish when visudo can skip the local rules directory."""
    local = etc / "sudoers.local.d"
    local.mkdir()
    local.chmod(0o770)
    add_deploy(state, _default_policy)
    run_ops(state)

    result = _publish(host, etc)
    assert result.returncode != 0
    assert "Remove group and other write permissions" in result.stderr
    assert not (etc / "sudoers").exists()
    assert not (etc / "sudoers.d").exists()


def test_refuses_to_purge_a_link(state: State, host: Host, etc: Path) -> None:
    """Do not purge through a symbolic link to a different directory."""
    local = etc / "sudoers.local.d"
    local.mkdir()
    (local / "local").touch()
    (etc / "sudoers.d").symlink_to(local)
    add_deploy(state, _default_policy)
    run_ops(state)

    result = _publish(host, etc)
    assert result.returncode != 0
    assert "Refusing to purge a symbolic link" in result.stderr
    assert (local / "local").exists()


@pytest.mark.parametrize(
    ("make_context", "message"),
    [
        (lambda: Sudoers(username="ALL"), "user name"),
        (lambda: Sudoers(no_password_group="bad,name"), "group name"),
        (lambda: Sudoers(config=SudoConfig(passprompt="alice\nbob")), "one line"),
    ],
)
def test_rejects_invalid_inputs(
    state: State, make_context: Callable[[], Sudoers], message: str
) -> None:
    """Reject values that would change sudoers syntax or broaden a grant."""

    def configure() -> None:
        with make_context():
            pass

    with pytest.raises(ValueError, match=message):
        add_deploy(state, configure)


def test_context_errors(state: State) -> None:
    """Reject reserved or conflicting names and registrations after exit."""

    def configure() -> None:
        with Sudoers() as rules:
            for name in ("00-sudogroup", "ignored.conf"):
                with pytest.raises(ValueError, match="reserved"):
                    rules.register_fragment(name, template="unused.j2")
            rules.register_fragment("10-extension", template="empty.j2")
            with pytest.raises(ValueError, match="conflicting"):
                rules.register_fragment("10-extension", template="other.j2")
        with pytest.raises(RuntimeError, match="closed"):
            rules.register_fragment("10-extension", template="empty.j2")

    add_deploy(state, configure)


def test_context_skips_policy_if_body_fails(state: State, host: Host) -> None:
    """Do not schedule sudoers operations if the context body raises."""

    def configure() -> None:
        with pytest.raises(RuntimeError, match="extension failed"), Sudoers() as rules:
            rules.register_fragment("10-extension", template="empty.j2")
            raise RuntimeError("extension failed")

    add_deploy(state, configure)
    run_ops(state)
    assert not any(
        " install sudo" in command or command.startswith("set -eu")
        for command in _commands(host)
    )


@pytest.mark.parametrize("hostname_result", [None, "bad name"])
def test_invalid_hostname(
    state: State,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    hostname_result: str | None,
) -> None:
    """Stop before scheduling sudoers changes when the target name is unusable."""
    monkeypatch.setattr(host, "get_fact", lambda *_args, **_kwargs: hostname_result)
    with pytest.raises(ValueError, match="target hostname"):
        add_deploy(state, _default_policy)
