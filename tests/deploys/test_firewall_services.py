"""Service requirements rendered and applied by the firewall provider."""

from __future__ import annotations

from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.deploys import mosh, syncthing
from mdinfra.firewall import Firewall


@pytest.mark.parametrize("tracking", [False, True])
def test_combines_service_requirements_once(
    state: State,
    host: Host,
    tracking: bool,
) -> None:
    """Render provider-owned rules and apply all exceptions only at the end."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def deploy() -> None:
        with Firewall(
            {"table_name": "firewall", "accept_incoming_ssh": tracking}
        ) as firewall:
            mosh.ensure(firewall=firewall, require_ssh_connection=tracking)
            syncthing.ensure(firewall=firewall)

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, deploy)
        run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert (
        sum("/usr/sbin/nft -f /etc/nftables/candidate.nft" in cmd for cmd in commands)
        == 1
    )
    assert not any("systemctl restart" in cmd for cmd in commands)
    rule = uploaded["/etc/nftables/include.d/21-mosh.nft"]
    assert "table inet firewall" in rule
    assert ("recent_ssh_connections" in rule) is tracking
    assert (
        "tcp dport 22000" in uploaded["/etc/nftables/include.d/50-syncthing_sync.nft"]
    )
    assert (
        "udp dport 21027"
        in uploaded["/etc/nftables/include.d/50-syncthing_discovery.nft"]
    )
    if tracking:
        assert (
            "set recent_ssh_connections4"
            in uploaded["/etc/nftables/include.d/20-ssh.nft"]
        )


def test_rejects_missing_ssh_tracking(state: State) -> None:
    """The safety hatch cannot satisfy the recent-SSH requirement."""

    def deploy() -> None:
        with Firewall({"accept_incoming_ssh": False}) as firewall:
            mosh.ensure(firewall=firewall)

    with pytest.raises(ValueError, match="requires SSH source tracking"):
        add_deploy(state, deploy)


def test_mosh_registration_is_idempotent_and_rejects_conflicts(state: State) -> None:
    """Repeated requirements agree on their range and source restriction."""

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.allow_mosh()
            firewall.allow_mosh()
            with pytest.raises(ValueError, match="conflicting"):
                firewall.allow_mosh(portrange=(62000, 62010))
            with pytest.raises(ValueError, match="port"):
                firewall.allow_mosh(portrange=(10, 1))

    add_deploy(state, deploy)
