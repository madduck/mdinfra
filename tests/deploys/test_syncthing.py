"""Tests for Syncthing's network requirements without nftables knowledge."""

from typing import cast
from unittest.mock import create_autospec

from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import syncthing


def test_installs_package_and_registers_ports(state: State, host: Host) -> None:
    """Request both ports without writing rules or managing any service."""
    firewall = create_autospec(Firewall, instance=True)
    add_deploy(state, syncthing.ensure, firewall=firewall)
    run_ops(state)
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
