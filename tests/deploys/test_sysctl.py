"""Exercise the sysctl context and deploy without writing live kernel settings."""

import re
import sys
from io import StringIO
from pathlib import Path
from shlex import split
from subprocess import run  # nosec B404
from typing import Any, cast

import pytest
from pyinfra.api.deploy import add_deploy, deploy
from pyinfra.api.exceptions import PyinfraError
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.operations import server

from mdinfra.contexts.sysctl import Sysctl
from mdinfra.deploys import sysctl

_DIRECTORY = "/etc/sysctl.d"
_RELOAD = "systemctl reload-or-restart systemd-sysctl.service"
_HEADER = "# Managed by mdinfra\n"
RESPONSES: dict[str, dict[str, str]] = {"fake_responses": {}}


@pytest.fixture
def uploads(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Record uploaded files without changing the fake connector's behaviour."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(self: FakeConnector, src: StringIO, dest: str, **kwargs: Any) -> bool:
        uploaded[dest] = src.getvalue()
        return original(self, src, dest, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    return uploaded


@pytest.mark.parametrize(
    ("distro", "version", "service"),
    [
        ("debian", "13", "procps.service"),
        ("debian", "14", "systemd-sysctl.service"),
        ("debian", None, "systemd-sysctl.service"),
        ("ubuntu", "12.04", "systemd-sysctl.service"),
    ],
)
def test_ensure_applies_live_and_persistent_settings(
    state: State,
    host: Host,
    uploads: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    distro: str,
    version: str | None,
    service: str,
) -> None:
    """Apply settings and reload the service for the target release."""
    release = f"/etc/os-release\nID={distro}\n"
    if version is not None:
        release += f'VERSION_ID="{version}"\n'
    responses = cast(FakeConnector, host.connector).data["fake_responses"]
    monkeypatch.setitem(responses, re.compile(r"cd /etc/ && for file in"), release)

    add_deploy(state, sysctl.ensure, {"vm.swappiness": 20})
    run_ops(state)
    assert uploads == {
        f"{_DIRECTORY}/90-mdinfra.conf": _HEADER + "vm.swappiness = 20\n"
    }
    commands = cast(FakeConnector, host.connector).executed_commands
    assert "sysctl vm.swappiness=20" in commands
    assert f"ln -s /usr/local/lib/sysctl.d {_DIRECTORY}/local" in commands
    assert commands[-1] == f"systemctl reload-or-restart {service}"
    assert not any(command.endswith(" -delete") for command in commands)


def test_collects_requirements_by_filename(
    state: State, host: Host, uploads: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Write one file per request and set each changed live value once."""
    responses = cast(FakeConnector, host.connector).data["fake_responses"]
    monkeypatch.setitem(
        responses, "sysctl vm.swappiness 2>/dev/null", "vm.swappiness = 20"
    )

    @deploy(name="example")
    def extension(settings: Sysctl) -> None:
        settings.require(
            {"vm.swappiness": "20", "fs.inotify.max_user_watches": 65536},
            source="example",
        )
        server.shell(commands="configure-example")

    def plan() -> None:
        with Sysctl({"vm.swappiness": 20}) as settings:
            extension(settings=settings)
            parameters = {"net.ipv4.ping_group_range": "0 65535"}
            settings.require(parameters, source="network", prio=5)
            settings.require(parameters, source="network", prio=5)
            parameters["net.ipv4.ping_group_range"] = "1 2"

    add_deploy(state, plan)
    run_ops(state)
    assert uploads == {
        f"{_DIRECTORY}/05-network.conf": _HEADER
        + "net.ipv4.ping_group_range = 0 65535\n",
        f"{_DIRECTORY}/50-example.conf": _HEADER
        + "fs.inotify.max_user_watches = 65536\nvm.swappiness = 20\n",
        f"{_DIRECTORY}/90-mdinfra.conf": _HEADER + "vm.swappiness = 20\n",
    }
    commands = cast(FakeConnector, host.connector).executed_commands
    assert commands.index("configure-example") < commands.index(
        "sysctl fs.inotify.max_user_watches=65536"
    )
    assert commands.count("sysctl fs.inotify.max_user_watches=65536") == 1
    assert "sysctl vm.swappiness=20" not in commands
    assert commands[-1] == _RELOAD


def test_removes_unmanaged_files_and_links(
    state: State, host: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Remove stale entries without following links or descending into directories."""
    responses = cast(FakeConnector, host.connector).data["fake_responses"]
    monkeypatch.setitem(
        responses, re.compile(r"-print -quit"), f"{_DIRECTORY}/stale.conf"
    )
    managed = f"{_DIRECTORY}/50-example.conf"
    monkeypatch.setitem(
        responses,
        re.compile(rf"stat .*{re.escape(managed)} "),
        "user=root group=root mode=lrwxrwxrwx atime=0 mtime=0 ctime=0 size=12 "
        f"'{managed}' -> 'target.conf'",
    )

    def plan() -> None:
        with Sysctl() as settings:
            settings.require({}, source="example")

    add_deploy(state, plan)
    run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    cleanup = next(command for command in commands if command.endswith(" -delete"))
    unlink = f"rm -f -- {managed}"
    assert commands.index(unlink) < commands.index(f"chown root:root {managed}")
    assert commands.index(cleanup) < commands.index(_RELOAD)

    directory = tmp_path / "sysctl.d"
    directory.mkdir()
    untouched = tmp_path / "local-settings"
    untouched.mkdir()
    manual_file = untouched / "95-local.conf"
    manual_file.touch()
    (directory / "local").symlink_to(untouched)
    (directory / "vendor.conf").symlink_to(manual_file)
    (directory / "50-example.conf").symlink_to(manual_file)
    (directory / "stale.conf").touch()
    (directory / ".stale").touch()
    (directory / "90-mdinfra.conf").touch()
    (directory / "subdir").mkdir()
    (directory / "subdir" / "nested.conf").touch()
    argv = split(unlink)
    argv[-1] = str(directory / "50-example.conf")
    run(argv, check=True)  # nosec B603
    (directory / "50-example.conf").touch()
    argv = split(cleanup)
    argv[1] = str(directory)
    run(argv, check=True)  # nosec B603
    assert {path.name for path in directory.iterdir()} == {
        "local",
        "50-example.conf",
        "90-mdinfra.conf",
        "subdir",
    }
    assert (directory / "local").readlink() == untouched
    assert (directory / "subdir" / "nested.conf").is_file()
    assert manual_file.is_file()


def test_cli_groups_host_specific_settings(tmp_path: Path) -> None:
    """Share summary rows and keep each host's settings in file order."""
    inventory = tmp_path / "inventory.py"
    inventory.write_text(
        'hosts = [(f"@fake/{name}", {"fake_delay": 0, "fake_delay_jitter": 0,\n'
        '          "fake_responses": {"cd /etc/ && for file in":\n'
        "              f'/etc/os-release\\nID=debian\\n"
        'VERSION_ID="{version}"\\n\'}})\n'
        '         for name, version in (("one", 13), ("two", 14), ("three", 14))]\n',
        encoding="utf-8",
    )
    deployment = tmp_path / "deploy.py"
    deployment.write_text(
        "from pyinfra import host\n"
        "from mdinfra.contexts.sysctl import Sysctl\n"
        'first = {"vm.swappiness": 20}\n'
        'second = {"fs.inotify.max_user_watches": 65536}\n'
        'if host.name.endswith("two"):\n'
        "    first, second = second, first\n"
        "with Sysctl(second) as settings:\n"
        '    if host.name.endswith("one"):\n'
        '        settings.require({}, source="early", prio=5)\n'
        '    if not host.name.endswith("three"):\n'
        '        settings.require(first, source="example")\n',
        encoding="utf-8",
    )
    # The CLI only connects to fake hosts and runs a temporary deploy.
    result = run(  # nosec B603
        [
            str(Path(sys.executable).with_name("pyinfra")),
            str(inventory),
            str(deployment),
            "--yes",
            "--debug",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    output = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", result.stderr)
    assert re.findall(r"^ +sysctl \| (.+?) {2,}(\d+)", output, re.MULTILINE) == [
        ("Ensure /etc/sysctl.d exists", "3"),
        ("Configure sysctl for early", "1"),
        ("Configure sysctl for example", "2"),
        ("Configure sysctl globals", "3"),
        ("Link the local sysctl directory", "3"),
        ("Reload procps settings", "3"),
    ]
    for hostname, first_key, second_key, reload in (
        (
            "one",
            "vm.swappiness",
            "fs.inotify.max_user_watches",
            "systemctl reload-or-restart procps.service",
        ),
        ("two", "fs.inotify.max_user_watches", "vm.swappiness", _RELOAD),
    ):
        prefix = f"on @fake/{hostname}: "
        assert (
            output.index(f"{prefix}sysctl {first_key}=")
            < output.index(f"{prefix}sysctl {second_key}=")
            < output.index(f"{prefix}{reload}")
        )
    assert f"on @fake/three: {_RELOAD}" in output


def test_conflict_prevents_scheduling(state: State, host: Host) -> None:
    """Refuse conflicting values and report the two files that specify them."""

    def plan() -> None:
        with Sysctl({"vm.swappiness": 20}) as settings:
            settings.require({"vm.swappiness": 40}, source="example")

    with pytest.raises(
        ValueError, match=r"vm\.swappiness.*50-example\.conf.*90-mdinfra\.conf"
    ):
        add_deploy(state, plan)
    assert not host.op_hash_order


def test_aborted_plan_does_not_schedule_changes(state: State, host: Host) -> None:
    """Do not apply settings or reload the service if the context body fails."""

    def plan() -> None:
        with Sysctl({"vm.swappiness": 20}):
            raise ValueError("service setup failed")

    with pytest.raises(ValueError, match="service setup failed"):
        add_deploy(state, plan)
    assert not host.op_hash_order


def test_requires_open_context_and_unique_filename(state: State) -> None:
    """Reject calls outside the context and a changed request for one filename."""
    settings = Sysctl()
    with pytest.raises(RuntimeError, match="closed"):
        settings.require({}, source="example")

    def plan() -> None:
        with settings:
            settings.require({}, source="example")
            with pytest.raises(ValueError, match="conflicting.*50-example"):
                settings.require({"vm.swappiness": 20}, source="example")
        with pytest.raises(RuntimeError, match="closed"):
            settings.require({}, source="example")

    add_deploy(state, plan)


@pytest.mark.parametrize(
    ("source", "prio", "message"),
    [
        ("../example", 50, "source"),
        ("example", -1, "priority"),
        ("example", 100, "priority"),
        ("mdinfra", 90, "reserved"),
    ],
)
def test_rejects_bad_filenames(
    state: State, source: str, prio: int, message: str
) -> None:
    """Reject path traversal, invalid priorities, and the reserved policy name."""

    def plan() -> None:
        with Sysctl() as settings:
            settings.require({}, source=source, prio=prio)

    with pytest.raises(ValueError, match=message):
        add_deploy(state, plan)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("-vm.swappiness", 20),
        ("vm.*", 20),
        ("vm.swappiness", "20\nvm.swappiness = 0"),
        ("vm.swappiness", "20\0"),
        ("vm.swappiness", True),
    ],
)
def test_rejects_invalid_settings(key: str, value: str | int) -> None:
    """Reject settings that inject a sysctl directive or a second line."""
    with pytest.raises(ValueError, match="sysctl"):
        Sysctl({key: value})


def test_failed_live_write_prevents_install_and_reload(
    state: State, host: Host, uploads: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Do not publish settings if the kernel rejects a requested value."""
    original_run = FakeConnector.run_shell_command

    def shell(self: FakeConnector, command: Any, **kwargs: Any) -> Any:
        success, output = original_run(self, command, **kwargs)
        return success and str(command) != "sysctl vm.swappiness=20", output

    monkeypatch.setattr(FakeConnector, "run_shell_command", shell)
    add_deploy(state, sysctl.ensure, {"vm.swappiness": 20})
    with pytest.raises(PyinfraError, match="No hosts remaining"):
        run_ops(state)
    assert not uploads
    assert _RELOAD not in cast(FakeConnector, host.connector).executed_commands
