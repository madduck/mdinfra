"""Test Docker package installation and firewall integration on a fake host."""

import json
from io import StringIO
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

_DAEMON_CONFIG = "/etc/docker/daemon.json"
_DAEMON_SETTINGS = {
    "iptables": False,
    "ip6tables": False,
    "ipv6": True,
    "firewall-backend": "nftables",
}
_SYNC = "/usr/local/libexec/mdinfra/docker/sync-nftables"
RESPONSES = {"fake_responses": {f"{POLICY_TOOL} publish": "policy-applied"}}
_SYNC_UNIT = "docker-nftables-sync.service"
_RESTORE = "/usr/local/libexec/mdinfra/docker/restore-nftables"
_RECOVER_UNIT = "mdinfra-nftables-reload-docker.service"


@pytest.fixture
def uploads(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Capture the contents of files the deploy uploads."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: StringIO, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    return uploaded


def test_installs_packages_without_firewall(state: State, host: Host) -> None:
    """Install both requested packages without setting up host firewall integration."""
    add_deploy(state, docker.ensure)
    run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    install = next(cmd for cmd in commands if "apt-get" in cmd and " install " in cmd)
    assert {"docker-compose", "docker.io"} <= set(install.split())
    assert not any("nftables" in cmd or "systemctl" in cmd for cmd in commands)


@pytest.mark.parametrize(
    "existing",
    [
        None,
        {
            "iptables": True,
            "ip6tables": True,
            "ipv6": False,
            "firewall-backend": "iptables",
            "log-driver": "json-file",
            "log-opts": {"max-size": "10m"},
            "dns": ["192.0.2.53"],
        },
        {**_DAEMON_SETTINGS, "iptables": 0, "ip6tables": 0, "ipv6": 1},
    ],
)
def test_updates_only_daemon_firewall_settings(
    state: State,
    host: Host,
    uploads: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    existing: dict[str, object] | None,
) -> None:
    """Create or update the JSON file without changing unrelated settings."""
    responses = cast(FakeConnector, host.connector).data["fake_responses"]
    monkeypatch.setitem(
        responses,
        f"cat {_DAEMON_CONFIG}",
        json.dumps(existing, indent=2)
        if existing is not None
        else f"__pyinfra_missing_{_DAEMON_CONFIG}",
    )
    add_deploy(state, docker.ensure)
    run_ops(state)
    config = json.loads(uploads[_DAEMON_CONFIG])
    assert config == {**(existing or {}), **_DAEMON_SETTINGS}
    assert config["iptables"] is False
    assert config["ip6tables"] is False
    assert config["ipv6"] is True


def test_keeps_matching_daemon_config(
    state: State, host: Host, uploads: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Leave the file alone when all four settings already match."""
    responses = cast(FakeConnector, host.connector).data["fake_responses"]
    monkeypatch.setitem(
        responses,
        f"cat {_DAEMON_CONFIG}",
        json.dumps({**_DAEMON_SETTINGS, "debug": True}),
    )
    add_deploy(state, docker.ensure)
    run_ops(state)
    assert _DAEMON_CONFIG not in uploads


@pytest.mark.parametrize("contents", ["{", "[]", None])
def test_rejects_invalid_or_unreadable_daemon_config(
    state: State,
    host: Host,
    uploads: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    contents: str | None,
) -> None:
    """Do not replace an existing file that the deploy cannot merge."""
    responses = cast(FakeConnector, host.connector).data["fake_responses"]
    monkeypatch.setitem(
        responses,
        f"cat {_DAEMON_CONFIG}",
        contents if contents is not None else f"__pyinfra_missing_{_DAEMON_CONFIG}",
    )
    monkeypatch.setitem(
        responses,
        f"{_DAEMON_CONFIG} 2> /dev/null",
        "user=root group=root mode=-rw-r--r-- atime=0 mtime=0 ctime=0 "
        f"size=1 '{_DAEMON_CONFIG}'",
    )
    with pytest.raises(ValueError, match=_DAEMON_CONFIG):
        add_deploy(state, docker.ensure)
    assert _DAEMON_CONFIG not in uploads


@pytest.mark.parametrize("policy_applied", [True, False])
@pytest.mark.parametrize("full_flush", [True, False])
def test_firewall_integration(
    state: State,
    host: Host,
    uploads: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    policy_applied: bool,
    full_flush: bool,
) -> None:
    """Run Docker's recovery callback after a successful firewall policy load."""
    run = FakeConnector.run_shell_command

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

    monkeypatch.setattr(FakeConnector, "run_shell_command", shell)
    add_deploy(state, deploy)
    run_ops(state)
    assert json.loads(uploads[_DAEMON_CONFIG]) == _DAEMON_SETTINGS
    rules = uploads["/etc/nftables/include.d/20-docker.nft"]
    assert "table inet host_filter" in rules
    assert "set docker-ifaces" in rules
    assert "docker-ifaces" not in uploads["/etc/nftables/baseline.nft"]
    assert "table=host_filter\n" in uploads[_SYNC]
    assert "exec 9>/run/mdinfra/docker/nftables.lock\n" in uploads[_SYNC]
    docker_drop_in = uploads[
        "/etc/systemd/system/docker.service.d/docker-nftables-sync.conf"
    ]
    assert f"Wants={_SYNC_UNIT}\n" in docker_drop_in
    unit = uploads[f"/etc/systemd/system/{_SYNC_UNIT}"]
    assert "After=docker.service nftables.service\n" in unit
    assert "PartOf=docker.service\n" in unit
    assert "ReloadPropagatedFrom" not in unit
    assert "RuntimeDirectory=mdinfra/docker" in unit
    assert f"ExecStart={_SYNC} watch" in unit
    assert f"ExecReload={_SYNC}" in unit
    recovery = uploads[f"/etc/systemd/system/{_RECOVER_UNIT}"]
    scope = "full" if full_flush else "managed"
    assert f"ExecStart={_RESTORE} {scope}\n" in recovery
    nftables = uploads["/etc/systemd/system/nftables.service"]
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
