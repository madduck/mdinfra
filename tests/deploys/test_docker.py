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
_RECOVER_UNIT = "docker-nftables-recover.service"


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
    rules = uploaded["/etc/mdinfra/nftables/include.d/20-docker.nft"]
    assert "table inet host_filter" in rules
    assert "set docker-ifaces" in rules
    assert "docker-ifaces" not in uploaded["/etc/mdinfra/nftables/baseline.nft"]
    assert "table=host_filter\n" in uploaded[_SYNC]
    assert "exec 9>/run/mdinfra/docker/nftables.lock\n" in uploaded[_SYNC]
    for service in ("docker.service", "nftables.service"):
        path = f"/etc/systemd/system/{service}.d/docker-nftables-sync.conf"
        assert f"Wants={_SYNC_UNIT}" in uploaded[path]
    unit = uploaded[f"/etc/systemd/system/{_SYNC_UNIT}"]
    assert "After=docker.service nftables.service" in unit
    assert "PartOf=docker.service nftables.service" in unit
    propagates_reload = "ReloadPropagatedFrom=nftables.service"
    assert (propagates_reload in unit) is not full_flush
    assert "RuntimeDirectory=mdinfra/docker" in unit
    assert f"ExecStart={_SYNC} watch" in unit
    assert f"ExecReload={_SYNC}" in unit
    nft_drop_in = uploaded[
        "/etc/systemd/system/nftables.service.d/docker-nftables-sync.conf"
    ]
    assert (f"Wants={_RECOVER_UNIT}" in nft_drop_in) is full_flush
    assert ("Before=docker.service" in nft_drop_in) is full_flush
    queue_recovery = (
        f"ExecReload=/bin/systemctl --no-block reload-or-restart {_RECOVER_UNIT}"
    )
    assert (queue_recovery in nft_drop_in) is full_flush
    docker_drop_in = uploaded[
        "/etc/systemd/system/docker.service.d/docker-nftables-sync.conf"
    ]
    assert _RECOVER_UNIT not in docker_drop_in
    recovery = uploaded[f"/etc/systemd/system/{_RECOVER_UNIT}"]
    assert ("PartOf=nftables.service" in recovery) is full_flush
    assert "Requisite=nftables.service\n" in recovery
    assert "After=nftables.service\n" in recovery
    assert "ExecStart=/bin/systemctl try-restart docker.service\n" in recovery
    assert "ExecReload=/bin/systemctl try-restart docker.service\n" in recovery
    assert "docker" not in uploaded["/etc/systemd/system/nftables.service"]
    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"chmod 755 {_SYNC}" in commands
    assert commands.count("systemctl daemon-reload") == 2
    assert not any("systemctl restart docker.service" in cmd for cmd in commands)
    publication = commands.index(f"{POLICY_TOOL} publish")
    selected = _RECOVER_UNIT if full_flush else _SYNC_UNIT
    starts = [
        (i, cmd)
        for i, cmd in enumerate(commands)
        if cmd in {f"systemctl start {_SYNC_UNIT}", f"systemctl start {_RECOVER_UNIT}"}
    ]
    assert [cmd for _, cmd in starts] == (
        [f"systemctl start {selected}"] if policy_applied else []
    )
    assert all(i > publication for i, _ in starts)
