"""Tests for :mod:`mdinfra.deploys.sshuser`."""

from __future__ import annotations

from typing import cast

from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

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
