"""Tests for Mosh's deployment-owned firewall requirements."""

from typing import cast
from unittest.mock import create_autospec

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import mosh


@pytest.mark.parametrize("require_ssh_connection", [False, True])
@pytest.mark.parametrize("portrange", [(60000, 61000), (62000, 62010)])
def test_installs_package_and_registers_requirement(
    state: State, host: Host, require_ssh_connection: bool, portrange: tuple[int, int]
) -> None:
    """Register a Mosh-owned template without applying rules from the deploy."""
    firewall = create_autospec(Firewall, instance=True)
    add_deploy(
        state,
        mosh.ensure,
        firewall=firewall,
        require_ssh_connection=require_ssh_connection,
        portrange=portrange,
    )
    run_ops(state)
    firewall.register_fragment.assert_called_once_with(
        "mosh",
        template="mosh/rule.j2",
        priority=21,
        context={
            "portrange": portrange,
            "require_ssh_connection": require_ssh_connection,
        },
    )
    commands = cast(FakeConnector, host.connector).executed_commands
    assert any(" install mosh" in command for command in commands)
    assert not any("nftables" in command for command in commands)


def test_default_requirements(state: State) -> None:
    """Use the existing default range and SSH source restriction."""
    firewall = create_autospec(Firewall, instance=True)
    add_deploy(state, mosh.ensure, firewall=firewall)
    firewall.register_fragment.assert_called_once_with(
        "mosh",
        template="mosh/rule.j2",
        priority=21,
        context={"portrange": (60000, 61000), "require_ssh_connection": True},
    )
