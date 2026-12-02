"""Service requirements rendered and applied by the firewall provider."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, cast
from unittest.mock import create_autospec, patch

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts import Firewall, Sysctl
from mdinfra.deploys import docker, libvirt, mosh, syncthing
from mdinfra.nftables import POLICY_TOOL

from .nftables_support import executed_commands, fake_state


@pytest.mark.parametrize("explicit_none", [False, True])
@pytest.mark.parametrize(
    ("deployment", "kwargs", "package"),
    [
        (mosh.ensure, {}, "mosh"),
        (
            syncthing.ensure,
            {"sysctl": create_autospec(Sysctl, instance=True)},
            "syncthing",
        ),
        (libvirt.ensure_daemon, {"libvirt": {}}, "libvirt-daemon"),
    ],
)
def test_deploys_without_firewall(
    state: State,
    host: Host,
    deployment: Callable[..., Any],
    kwargs: dict[str, Any],
    package: str,
    explicit_none: bool,
) -> None:
    """Install packages without registering or applying firewall requirements."""
    with (
        patch.object(Firewall, "register_fragment") as register_fragment,
        patch.object(Firewall, "allow_port") as allow_port,
        patch.object(Firewall, "on_reload") as on_reload,
    ):
        add_deploy(
            state, deployment, **kwargs, **({"firewall": None} if explicit_none else {})
        )
        run_ops(state)

    register_fragment.assert_not_called()
    allow_port.assert_not_called()
    on_reload.assert_not_called()
    commands = cast(FakeConnector, host.connector).executed_commands
    assert any(f" install {package}" in command for command in commands)
    assert not any(
        path in command
        for command in commands
        for path in (
            "/etc/nftables",
            "/usr/sbin/nft",
            "integration-with-nft",
            "restore-nftables",
        )
    )
    if package == "libvirt-daemon":
        assert any('firewall_backend = "nftables"' in command for command in commands)
        assert any("libvirt-hook.sh" in command for command in commands)
        assert any("libvirt-guests.local" in command for command in commands)
    assert state.results[host].error_ops == 0


def test_removes_retired_reload_units_before_applying_policy() -> None:
    """Stop the old systemd hooks from recovering the same services twice."""
    retired = (
        "/etc/systemd/system/docker-nftables-recover.service",
        "/etc/systemd/system/libvirt-nftables-restore.service",
        "/etc/systemd/system/nftables.service.d/docker-nftables-sync.conf",
        "/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf",
    )
    state = fake_state(contents=dict.fromkeys(retired, "# Managed by mdinfra\n"))

    def deploy() -> None:
        with Firewall() as firewall:
            docker.ensure(firewall=firewall)
            libvirt.ensure_daemon(libvirt={}, firewall=firewall)

    add_deploy(state, deploy)
    run_ops(state)
    commands = executed_commands(state)
    load_units = len(commands) - 1 - commands[::-1].index("systemctl daemon-reload")
    assert all(commands.index(f"rm -f {path}") < load_units for path in retired)
    assert load_units < commands.index(f"{POLICY_TOOL} publish")


@pytest.mark.parametrize("tracking", [False, True])
def test_combines_service_requirements_once(
    state: State,
    host: Host,
    tracking: bool,
) -> None:
    """Render deployment-owned rules and apply all exceptions only at the end."""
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
            syncthing.ensure(
                sysctl=create_autospec(Sysctl, instance=True), firewall=firewall
            )

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, deploy)
        run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert commands.count(f"{POLICY_TOOL} publish") == 1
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
        assert "set recent_ssh_connections4" in rule
        assert (
            "recent_ssh_connections"
            not in uploaded["/etc/nftables/include.d/20-ssh.nft"]
        )


def test_mosh_tracking_is_independent_of_ssh_policy(state: State, host: Host) -> None:
    """Mosh supplies tracking even when the built-in SSH accept rule is disabled."""

    def deploy() -> None:
        with Firewall({"accept_incoming_ssh": False}) as firewall:
            mosh.ensure(firewall=firewall)

    add_deploy(state, deploy)
    run_ops(state)
    assert state.results[host].error_ops == 0


def test_mosh_registration_is_idempotent_and_rejects_conflicts(state: State) -> None:
    """Repeated requirements agree on their range and source restriction."""

    def deploy() -> None:
        with Firewall() as firewall:
            mosh.ensure(firewall=firewall)
            mosh.ensure(firewall=firewall)
            with pytest.raises(ValueError, match="conflicting"):
                mosh.ensure(firewall=firewall, portrange=(62000, 62010))
            with pytest.raises(ValueError, match="port"):
                mosh.ensure(firewall=firewall, portrange=(10, 1))

    add_deploy(state, deploy)
