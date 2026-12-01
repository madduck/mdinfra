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

_SYNC = "/usr/local/libexec/mdinfra/docker/sync-nftables"
RESPONSES = {"fake_responses": {f"{POLICY_TOOL} publish": "policy-applied"}}
_SYNC_UNIT = "docker-nftables-sync.service"
_RESTORE = "/usr/local/libexec/mdinfra/docker/restore-nftables"
_RECOVER_UNIT = "mdinfra-nftables-reload-docker.service"


def test_installs_packages_without_firewall(state: State, host: Host) -> None:
    """Install both requested packages without touching the firewall or Docker."""
    add_deploy(state, docker.ensure)
    run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    install = next(cmd for cmd in commands if "apt-get" in cmd and " install " in cmd)
    assert {"docker-compose", "docker.io"} <= set(install.split())
    assert not any("nftables" in cmd or "systemctl" in cmd for cmd in commands)


@pytest.mark.parametrize("policy_applied", [True, False])
@pytest.mark.parametrize("full_flush", [True, False])
def test_firewall_integration(
    state: State,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    policy_applied: bool,
    full_flush: bool,
) -> None:
    """Recover Docker's tables only after a successful full flush."""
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
        with Firewall(
            {"table_name": "host_filter", "enforce_entire_ruleset": full_flush}
        ) as firewall:
            docker.ensure(firewall=firewall)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    monkeypatch.setattr(FakeConnector, "run_shell_command", shell)
    add_deploy(state, deploy)
    run_ops(state)
    rules = uploaded["/etc/nftables/include.d/20-docker.nft"]
    assert "table inet host_filter" in rules
    assert "set docker-ifaces" in rules
    assert "docker-ifaces" not in uploaded["/etc/nftables/baseline.nft"]
    assert "table=host_filter\n" in uploaded[_SYNC]
    assert "exec 9>/run/mdinfra/docker/nftables.lock\n" in uploaded[_SYNC]
    docker_drop_in = uploaded[
        "/etc/systemd/system/docker.service.d/docker-nftables-sync.conf"
    ]
    assert f"Wants={_SYNC_UNIT}\n" in docker_drop_in
    unit = uploaded[f"/etc/systemd/system/{_SYNC_UNIT}"]
    assert "After=docker.service nftables.service\n" in unit
    assert "PartOf=docker.service\n" in unit
    assert "ReloadPropagatedFrom" not in unit
    assert "RuntimeDirectory=mdinfra/docker" in unit
    assert f"ExecStart={_SYNC} watch" in unit
    assert f"ExecReload={_SYNC}" in unit
    recovery = uploaded[f"/etc/systemd/system/{_RECOVER_UNIT}"]
    scope = "full" if full_flush else "managed"
    assert f"ExecStart={_RESTORE} {scope}\n" in recovery
    nftables = uploaded["/etc/systemd/system/nftables.service"]
    assert "Before=docker.service\n" in nftables
    assert f"ExecReload={POLICY_TOOL} reload {_RECOVER_UNIT}\n" in nftables
    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"chmod 755 {_SYNC}" in commands
    assert commands.count("systemctl daemon-reload") == 2
    assert not any("systemctl restart docker.service" in cmd for cmd in commands)
    publication = commands.index(f"{POLICY_TOOL} publish")
    restore = f"systemctl restart {_RECOVER_UNIT}"
    assert commands.count(restore) == int(policy_applied)
    if policy_applied:
        assert commands.index(restore) > publication
