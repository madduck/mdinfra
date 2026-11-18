"""Tests for :mod:`mdinfra.deploys.sshuser`."""

from __future__ import annotations

from typing import Any, cast

import pytest
from pyinfra.api.command import StringCommand
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput

from mdinfra.deploys import sshuser

UID = 1000
SERVICE = f"user@{UID}.service"

RESPONSES = {
    "fake_responses": {
        "id --user": str(UID),
        "is-enabled": "enabled",
    },
    "fake_delay": 0,
    "fake_delay_jitter": 0,
}


def _commands(host: Host) -> list[str]:
    """Return the commands the fake connector has executed.

    Args:
        host: The host whose connector to inspect.

    Returns:
        The list of executed command strings.
    """
    return cast(FakeConnector, host.connector).executed_commands


def test_disable_systemd_user_session_masks_the_service(
    state: State,
    host: Host,
) -> None:
    """The deployment masks the systemd service of the deployment user."""
    add_deploy(state, sshuser.disable_systemd_user_session)
    run_ops(state)

    masks = [cmd for cmd in _commands(host) if " mask " in cmd]
    assert len(masks) == 1
    assert SERVICE in masks[0]


def test_disable_systemd_user_session_groups_hosts_with_different_uids(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Use one operation heading and mask only the units that need it."""
    hosts = {
        "@fake/one": (1001, "masked"),
        "@fake/two": (1002, "enabled"),
        "@fake/three": (1003, "masked"),
        "@fake/four": (1004, "enabled"),
    }
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (
                    name,
                    {"fake_responses": {"id --user": str(uid), "is-enabled": status}},
                )
                for name, (uid, status) in hosts.items()
            ],
            {"fake_delay": 0, "fake_delay_jitter": 0},
        )
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    original = FakeConnector.run_shell_command

    def run_command(
        connector: FakeConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        text = command if isinstance(command, str) else command.get_masked_value()
        if text == "id --user":
            assert kwargs["_sudo"] is False
        if " mask " in text:
            assert kwargs["_sudo"] is True
        return original(connector, command, **kwargs)

    monkeypatch.setattr(FakeConnector, "run_shell_command", run_command)
    add_deploy(state, sshuser.disable_systemd_user_session)
    run_ops(state)

    assert sum("Starting operation:" in msg for msg in caplog.messages) == 1
    assert sum(msg.endswith("No changes") for msg in caplog.messages) == 2
    assert not any(msg.endswith("Skipped") for msg in caplog.messages)
    for name, (uid, status) in hosts.items():
        commands = _commands(inventory.get_host(name))
        unit = f"user@{uid}.service"
        assert any(f"is-enabled {unit}" in cmd for cmd in commands)
        masks = [cmd for cmd in commands if " mask " in cmd]
        assert masks == ([f"systemctl mask {unit}"] if status == "enabled" else [])
