"""Libvirt-owned rules and restoration through the generic firewall API."""

from __future__ import annotations

from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.operations import server

from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import libvirt
from mdinfra.nftables import POLICY_TOOL

_RESTORE = "/usr/local/libexec/mdinfra/libvirt/restore-nftables"
_RESTORE_UNIT = "mdinfra-nftables-reload-libvirtd.service"
RESPONSES = {"fake_responses": {f"{POLICY_TOOL} publish": "policy-applied"}}


@pytest.mark.parametrize("bridges", [[], ["virbr0", "virbr1"]])
@pytest.mark.parametrize("enforce_entire_ruleset", [False, True])
def test_deploy_installs_integration_and_restores_after_final_apply(
    state: State,
    host: Host,
    bridges: list[str],
    enforce_entire_ruleset: bool,
) -> None:
    """Use one provider table name and restore active bridges after replacement."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def deploy() -> None:
        with Firewall(
            {"table_name": "firewall", "enforce_entire_ruleset": enforce_entire_ruleset}
        ) as firewall:
            libvirt.ensure_daemon(
                libvirt={"daemon": {"bridge_interfaces": bridges}}, firewall=firewall
            )

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, deploy)
        run_ops(state)
    rules = uploaded["/etc/nftables/include.d/20-libvirt.nft"]
    assert "table inet firewall" in rules
    assert "chain input_new" in rules
    assert ("elements" in rules) is bool(bridges)
    assert "libvirt_ifaces" not in uploaded["/etc/nftables/baseline.nft"]
    for bridge in bridges:
        assert f'"{bridge}"' in rules
    assert (
        "TABLE=firewall\n"
        in uploaded["/etc/libvirt/hooks/network.d/integration-with-nft"]
    )
    unit = uploaded[f"/etc/systemd/system/{_RESTORE_UNIT}"]
    scope = "full" if enforce_entire_ruleset else "managed"
    assert f"ExecStart={_RESTORE} {scope}\n" in unit
    assert "After=nftables.service libvirtd.service\n" in unit
    assert "Requires=libvirtd.service" not in unit
    nftables = uploaded["/etc/systemd/system/nftables.service"]
    assert "Before=libvirtd.service\n" in nftables
    assert f"ExecReload={POLICY_TOOL} reload {_RESTORE_UNIT}\n" in nftables
    commands = cast(FakeConnector, host.connector).executed_commands
    final = next(i for i, cmd in enumerate(commands) if f"{POLICY_TOOL} publish" == cmd)
    assert final < commands.index(f"systemctl restart {_RESTORE_UNIT}")
    assert commands.count("systemctl daemon-reload") == 1
    for path, mode in (
        ("/etc/libvirt/hooks/network.d/integration-with-nft", "755"),
        (_RESTORE, "755"),
        (f"/etc/systemd/system/{_RESTORE_UNIT}", "644"),
    ):
        assert f"chmod {mode} {path}" in commands


def test_conflicting_libvirt_requests_fail(state: State) -> None:
    """One host has one agreed set of initial guest bridges."""

    def deploy() -> None:
        with Firewall() as firewall:
            libvirt.ensure_daemon(
                libvirt={"daemon": {"bridge_interfaces": ["virbr0"]}}, firewall=firewall
            )
            libvirt.ensure_daemon(
                libvirt={"daemon": {"bridge_interfaces": ["virbr0", "virbr0"]}},
                firewall=firewall,
            )
            with pytest.raises(ValueError, match="conflicting"):
                libvirt.ensure_daemon(
                    libvirt={"daemon": {"bridge_interfaces": ["virbr1"]}},
                    firewall=firewall,
                )

    add_deploy(state, deploy)


@pytest.mark.parametrize("enforce_entire_ruleset", [False, True])
def test_ignored_service_error_does_not_restore_bridges(
    state: State, host: Host, enforce_entire_ruleset: bool
) -> None:
    """Do not invoke restoration when the complete policy was not applied."""
    original = FakeConnector.run_shell_command

    def run(self: FakeConnector, command: Any, **kwargs: Any) -> Any:
        success, output = original(self, command, **kwargs)
        return (False if str(command) == "failed-service" else success), output

    def deploy() -> None:
        with Firewall({"enforce_entire_ruleset": enforce_entire_ruleset}) as firewall:
            libvirt.ensure_daemon(libvirt={}, firewall=firewall)
            server.shell(commands="failed-service", _ignore_errors=True)

    with patch.object(FakeConnector, "run_shell_command", run):
        add_deploy(state, deploy)
        run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"systemctl restart {_RESTORE_UNIT}" not in commands
