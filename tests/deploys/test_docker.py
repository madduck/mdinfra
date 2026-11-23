"""Test Docker package installation and firewall integration on a fake host."""

from typing import Any, cast

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import docker
from mdinfra.nftables import POLICY_TOOL

RESPONSES = {"fake_responses": {f"{POLICY_TOOL} publish": "policy-applied"}}
_SYNC_UNIT = "docker-nftables-sync.service"


def test_installs_packages_without_firewall(state: State, host: Host) -> None:
    """Install both requested packages without touching the firewall or Docker."""
    add_deploy(state, docker.ensure)
    run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    install = next(cmd for cmd in commands if "apt-get" in cmd and " install " in cmd)
    assert {"docker-compose", "docker.io"} <= set(install.split())
    assert not any("nftables" in cmd or "systemctl" in cmd for cmd in commands)


@pytest.mark.parametrize("policy_applied", [True, False])
def test_firewall_integration(
    state: State,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    policy_applied: bool,
) -> None:
    """Install Docker-owned integration and refresh it only after a policy load."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file
    run = FakeConnector.run_shell_command

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def shell(self: FakeConnector, command: Any, **kwargs: Any) -> Any:
        success, output = run(self, command, **kwargs)
        if str(command) == f"{POLICY_TOOL} publish" and not policy_applied:
            return success, []
        return success, output

    def deploy() -> None:
        with Firewall({"table_name": "host_filter"}) as firewall:
            docker.ensure(firewall=firewall)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    monkeypatch.setattr(FakeConnector, "run_shell_command", shell)
    add_deploy(state, deploy)
    run_ops(state)
    rules = uploaded["/etc/nftables/include.d/20-docker.nft"]
    assert "table inet host_filter" in rules
    assert "set docker-ifaces" in rules
    assert "docker-ifaces" not in uploaded["/etc/nftables/baseline.nft"]
    assert "table=host_filter\n" in uploaded["/usr/local/libexec/sync-docker-nftables"]
    for service in ("docker.service", "nftables.service"):
        path = f"/etc/systemd/system/{service}.d/docker-nftables-sync.conf"
        assert f"Wants={_SYNC_UNIT}" in uploaded[path]
    unit = uploaded[f"/etc/systemd/system/{_SYNC_UNIT}"]
    assert "After=docker.service nftables.service" in unit
    assert "PartOf=docker.service nftables.service" in unit
    assert "ReloadPropagatedFrom=nftables.service" in unit
    assert "ExecReload=/usr/local/libexec/sync-docker-nftables" in unit
    assert "docker" not in uploaded["/etc/systemd/system/nftables.service"]
    commands = cast(FakeConnector, host.connector).executed_commands
    assert "chmod 755 /usr/local/libexec/sync-docker-nftables" in commands
    assert commands.count("systemctl daemon-reload") == 2
    assert not any("systemctl restart docker.service" in cmd for cmd in commands)
    publication = commands.index(f"{POLICY_TOOL} publish")
    starts = [
        i for i, cmd in enumerate(commands) if f"systemctl start {_SYNC_UNIT}" in cmd
    ]
    assert len(starts) == int(policy_applied)
    assert all(i > publication for i in starts)


def test_rejects_full_ruleset_flush(state: State) -> None:
    """Reject a policy that would erase Docker's own firewall rules."""

    def deploy() -> None:
        with Firewall({"enforce_entire_ruleset": True}) as firewall:
            docker.ensure(firewall=firewall)

    with pytest.raises(ValueError, match="enforce_entire_ruleset=False"):
        add_deploy(state, deploy)
