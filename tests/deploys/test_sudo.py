"""Exercise the sudo deploy and its staged publication in an isolated tree."""

import shutil
import subprocess  # nosec B404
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

from mdinfra.contexts.sudoers import Sudoers
from mdinfra.deploys import sudo

RESPONSES = {"fake_responses": {"uname -n": "target.example.org", "uname -s": "Linux"}}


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
        ["sh", "-c", commands + script],
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )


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
    add_deploy(state, sudo.ensure)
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

    add_deploy(state, sudo.ensure)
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
    assert (managed / "00-defaults").read_text() == (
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
    assert main.read_text() == f"@includedir {managed}\n@includedir {local}\n"
    assert main.stat().st_mode & 0o777 == 0o660
    assert (managed / "01-mdinfra").stat().st_mode & 0o777 == 0o440
    assert not (managed / "01-mdinfra").is_symlink()
    assert (managed / "01-mdinfra").read_text() == (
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


def test_group_configuration_and_extension(
    state: State, host: Host, etc: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Render explicit settings and collect extensions after calling ensure."""
    visudo = shutil.which("visudo", path="/usr/sbin:/sbin")
    templates = etc.parent / "templates"
    templates.mkdir()
    (templates / "extension.j2").write_text(
        "backup LOCALHOST = (root) {{ command }}\n", encoding="utf-8"
    )
    monkeypatch.chdir(etc.parent)

    def configure() -> None:
        with Sudoers() as rules:
            sudo.ensure(
                config=sudo.SudoConfig(
                    env_reset=False,
                    mail_badpass=True,
                    passwd_tries=3,
                    passprompt='[sudo] "password" \\ ',
                    listpw="all",
                ),
                no_password_group="operators",
                username="automation",
                sudoers=rules,
            )
            for _ in range(2):
                rules.register_fragment(
                    "10-backup",
                    template="extension.j2",
                    context={"command": "/usr/bin/true"},
                )

    add_deploy(state, configure)
    run_ops(state)
    commands = _commands(host)
    group = next(command for command in commands if "groupadd" in command)
    assert "operators" in group
    assert "--system" in group or "-r" in group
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
    assert (managed / "00-sudogroup").read_text().splitlines()[1::3] == [
        "%sudo LOCALHOST = (ALL:ALL) PASSWD: ALL",
        "%operators LOCALHOST = (ALL:ALL) NOPASSWD: ALL",
    ]
    assert (managed / "01-mdinfra").read_text() == (
        "Defaults:automation !requiretty\n"
        "automation LOCALHOST = (ALL:ALL) NOPASSWD: ALL\n"
    )
    assert (
        managed / "10-backup"
    ).read_text() == "backup LOCALHOST = (root) /usr/bin/true\n"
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
    add_deploy(state, sudo.ensure)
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
    add_deploy(state, sudo.ensure)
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
    add_deploy(state, sudo.ensure)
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
    add_deploy(state, sudo.ensure)
    run_ops(state)

    result = _publish(host, etc)
    assert result.returncode != 0
    assert "Refusing to purge a symbolic link" in result.stderr
    assert (local / "local").exists()


@pytest.mark.parametrize(
    ("configure", "message"),
    [
        (lambda: sudo.ensure(username="ALL"), "user name"),
        (lambda: sudo.ensure(no_password_group="bad,name"), "group name"),
        (
            lambda: sudo.ensure(config=sudo.SudoConfig(passprompt="alice\nbob")),
            "one line",
        ),
    ],
)
def test_rejects_invalid_inputs(
    state: State, configure: Callable[[], None], message: str
) -> None:
    """Reject values that would change sudoers syntax or broaden a grant."""
    with pytest.raises(ValueError, match=message):
        add_deploy(state, configure)


def test_context_errors(state: State) -> None:
    """Reject reserved names, names sudo skips, and conflicting requests."""

    def configure() -> None:
        with Sudoers() as rules:
            for name in ("00-sudogroup", "ignored.conf"):
                with pytest.raises(ValueError, match="reserved"):
                    rules.register_fragment(name, template="unused.j2")
            rules.register_fragment("10-extension", template="empty.j2")
            with pytest.raises(ValueError, match="conflicting"):
                rules.register_fragment("10-extension", template="other.j2")
            sudo.ensure(sudoers=rules)
            with pytest.raises(RuntimeError, match="only once"):
                sudo.ensure(sudoers=rules)

    add_deploy(state, configure)


def test_context_without_ensure(state: State) -> None:
    """Do not install or purge policy from an unconfigured context."""

    def configure() -> None:
        with Sudoers():
            pass

    with pytest.raises(RuntimeError, match="Call sudo.ensure inside"):
        add_deploy(state, configure)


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
        add_deploy(state, sudo.ensure)
