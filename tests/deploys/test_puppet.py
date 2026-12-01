"""Tests for the Puppet deployments."""

from pathlib import Path
from typing import Any, cast

import pytest
from pyinfra.api.command import StringCommand
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.local import LocalConnector
from pyinfra.connectors.util import CommandOutput

from mdinfra.deploys import puppet


@pytest.mark.parametrize(
    ("substate", "enablement", "installed", "options", "expected"),
    [
        ("running", "enabled", True, {}, ["stop", "mask"]),
        ("running", "enabled", True, {"purge": True}, ["stop", "mask", "purge"]),
        ("running", "masked", True, {}, ["stop"]),
        ("dead", "disabled", True, {}, ["mask"]),
        ("dead", "masked", False, {"purge": True}, []),
    ],
)
def test_disable(
    substate: str,
    enablement: str,
    installed: bool,
    options: dict[str, bool],
    expected: list[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Stop before masking, and purge the package only on request."""
    hostname = "@fake/puppet"
    responses = {
        "systemctl show": f"Id=puppet.service\nSubState={substate}",
        "is-enabled puppet.service": enablement,
        "dpkg -l": "ii  puppet-agent  8.0.0  amd64  Puppet agent" if installed else "",
    }
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [(hostname, {"fake_responses": responses})],
            {"fake_delay": 0, "fake_delay_jitter": 0},
        )
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    add_deploy(state, puppet.disable, **options)
    run_ops(state)

    commands = cast(FakeConnector, inventory.get_host(hostname).connector)
    actions = [
        verb
        for command in commands.executed_commands
        for verb, target in (
            ("stop", "puppet.service"),
            ("mask", "puppet.service"),
            ("purge", "puppet-agent"),
        )
        if f" {verb} {target}" in command
    ]
    assert actions == expected
    assert not any(" remove puppet-agent" in cmd for cmd in commands.executed_commands)
    if not options:
        assert not any("dpkg -l" in cmd for cmd in commands.executed_commands)
    headings = [msg for msg in caplog.messages if "Starting operation:" in msg]
    assert len(headings) == (3 if options else 2)
    assert all("Starting operation: puppet |" in msg for msg in headings)


def test_cleanup(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Remove literal paths in one operation and report when no paths remain."""
    file = tmp_path / "puppet's old [config]*"
    file.touch()
    directory = tmp_path / "puppet data"
    directory.mkdir()
    (directory / "cache").touch()
    link = tmp_path / "old link"
    link.symlink_to(tmp_path / "missing target")
    unrelated = tmp_path / "puppet's old c"
    unrelated.touch()
    paths = [str(path) for path in (tmp_path / "missing", file, directory, link)]
    run_shell = LocalConnector.run_shell_command

    def without_sudo(
        connector: LocalConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if isinstance(command, str):
            command = StringCommand(command)
        assert kwargs["_sudo"] is True
        kwargs["_sudo"] = False
        return run_shell(connector, command, **kwargs)

    monkeypatch.setattr(LocalConnector, "run_shell_command", without_sudo)

    for requested, changed in ((paths, True), (paths, False), ([], False)):
        caplog.clear()
        inventory = Inventory((["@local"], {}))  # type: ignore[no-untyped-call]
        state = State(inventory, Config())  # type: ignore[no-untyped-call]
        connect_all(state)
        add_deploy(state, puppet.cleanup, paths=requested)
        run_ops(state)

        headings = [msg for msg in caplog.messages if "Starting operation:" in msg]
        assert len(headings) == 1
        assert "puppet | Remove Puppet files and directories" in headings[0]
        assert any(msg.endswith("No changes") for msg in caplog.messages) == (
            not changed
        )
        assert not file.exists()
        assert not directory.exists()
        assert not link.is_symlink()
        assert unrelated.exists()
