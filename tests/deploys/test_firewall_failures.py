"""Firewall failure recovery and host isolation tests."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.exceptions import PyinfraError
from pyinfra.api.host import Host
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.context import ctx_host
from pyinfra.operations import server

from mdinfra.contexts.firewall import Firewall
from mdinfra.nftables import POLICY_TOOL


def test_failed_finalisation_releases_host(state: State) -> None:
    """A scheduling error must not leave the host marked as active."""

    def deploy() -> None:
        with patch(
            "mdinfra.contexts.firewall.bootstrap_files",
            side_effect=ValueError("broken setup"),
        ):
            with pytest.raises(ValueError, match="broken setup"):
                with Firewall():
                    pass
        with Firewall():
            pass

    add_deploy(state, deploy)


def test_host_isolation_and_cross_host_registration() -> None:
    """Requests cannot leak between hosts or use another host's open context."""
    inventory = Inventory(
        (["@fake/one", "@fake/two"], {"fake_delay": 0, "fake_delay_jitter": 0})
    )  # type: ignore[no-untyped-call]
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    contexts: list[tuple[Host, Firewall]] = []

    def deploy() -> None:
        firewall = Firewall()
        firewall.__enter__()
        if contexts:
            with pytest.raises(RuntimeError, match="another host"):
                contexts[0][1].allow_port("wrong-host", port=80, protocol="tcp")
        contexts.append((ctx_host.get(), firewall))  # type: ignore[no-untyped-call]

    def finish(firewall: Firewall, name: str) -> None:
        firewall.allow_port(name, port=443, protocol="tcp")
        firewall.__exit__(None, None, None)

    add_deploy(state, deploy)
    for host, firewall in contexts:
        add_deploy(state, finish, firewall, host.name, host=host)
    run_ops(state)
    assert all(state.results[host].error_ops == 0 for host in inventory)


def test_requests_validate_lifecycle_protocol_and_ranges(state: State) -> None:
    """Validate boundary inputs and render ranges with source restrictions."""
    firewall = Firewall()
    with pytest.raises(RuntimeError, match="closed"):
        firewall.allow_port("early", port=443, protocol="tcp")

    def deploy() -> None:
        with firewall:
            with pytest.raises(ValueError, match="protocol"):
                firewall.allow_port("wrong", port=443, protocol="sctp")  # type: ignore[arg-type]
            firewall.allow_port(
                "range",
                port=(9000, 9010),
                protocol="udp",
                source="2001:db8::/32",
                interface="eth0",
            )

    add_deploy(state, deploy)
    run_ops(state)


@pytest.mark.parametrize("failure", ["upload", "permissions"])
def test_failed_batch_stops_writes_and_leaves_firewall_alone(
    state: State, host: Host, failure: str
) -> None:
    """A partial batch failure cannot apply the policy or run callbacks."""
    broken = "/etc/mdinfra/nftables/include.d/50-broken.nft"
    uploads: list[str] = []
    original_upload = FakeConnector.put_file
    original_run = FakeConnector.run_shell_command

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploads.append(remote_filename)
        if failure == "upload" and remote_filename == broken:
            return False
        return original_upload(self, filename, remote_filename, **kwargs)

    def run(self: FakeConnector, command: Any, **kwargs: Any) -> Any:
        success, output = original_run(self, command, **kwargs)
        failed = failure == "permissions" and str(command) == f"chmod 660 {broken}"
        return (False if failed else success), output

    def restore(policy_loaded: Callable[[], bool]) -> None:
        server.shell(commands="restore-after-batch", _if=policy_loaded)

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.allow_port("broken", port=443, protocol="tcp")
            firewall.allow_port("later", port=8443, protocol="tcp")
            firewall.after_apply("restore", restore)

    with (
        patch.object(FakeConnector, "put_file", upload),
        patch.object(FakeConnector, "run_shell_command", run),
    ):
        add_deploy(state, deploy)
        with pytest.raises(PyinfraError, match="No hosts remaining"):
            run_ops(state)
    assert "/etc/mdinfra/nftables/include.d/00-accounting.nft" in uploads
    assert broken in uploads
    assert "/etc/mdinfra/nftables/include.d/50-later.nft" not in uploads
    assert "/etc/mdinfra/nftables/ruleset.nft" not in uploads
    commands = cast(FakeConnector, host.connector).executed_commands
    assert state.results[host].error_ops == 1
    assert "restore-after-batch" not in commands
    assert f"{POLICY_TOOL} publish" not in commands
    assert "systemctl start nftables.service" not in commands
    assert "systemctl restart nftables.service" not in commands
