"""Test Syncthing's package installation and host requirements."""

from typing import cast
from unittest.mock import create_autospec

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts import Firewall, Sysctl
from mdinfra.deploys import syncthing


@pytest.mark.parametrize(
    ("settings", "watchers"),
    [(None, 262144), ({}, 262144), ({"max_watchers": 524288}, 524288)],
)
def test_installs_package_and_registers_requirements(
    state: State, host: Host, settings: dict[str, int] | None, watchers: int
) -> None:
    """Request ports and a watch limit without applying policy or managing a service."""
    firewall = create_autospec(Firewall, instance=True)
    sysctl = create_autospec(Sysctl, instance=True)
    kwargs = {} if settings is None else {"settings": settings}
    add_deploy(state, syncthing.ensure, sysctl=sysctl, firewall=firewall, **kwargs)
    run_ops(state)
    sysctl.require.assert_called_once_with(
        {"fs.inotify.max_user_watches": watchers}, source="syncthing"
    )
    firewall.allow_port.assert_any_call("syncthing/sync", port=22000, protocol="tcp")
    firewall.allow_port.assert_any_call(
        "syncthing/discovery", port=21027, protocol="udp"
    )
    assert firewall.allow_port.call_count == 2
    commands = cast(FakeConnector, host.connector).executed_commands
    assert any(" install syncthing" in command for command in commands)
    assert not any(
        "nftables" in command or "systemctl" in command for command in commands
    )
