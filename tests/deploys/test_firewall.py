"""Tests for the host-local firewall context and its two policy boundaries."""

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

from mdinfra.firewall import Firewall


def test_applies_baseline_before_services_and_complete_policy_after(
    state: State,
    host: Host,
) -> None:
    """Collect requests without allowing a service to apply the firewall."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def deploy() -> None:
        with Firewall({"table_name": "firewall"}) as firewall:
            firewall.allow_port("syncthing/sync", port=22000, protocol="tcp")
            firewall.allow_port("syncthing/sync", port=22000, protocol="tcp")
            server.shell(commands="install-service")

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, deploy)
        run_ops(state)

    commands = cast(FakeConnector, host.connector).executed_commands
    baseline = next(
        i
        for i, cmd in enumerate(commands)
        if "systemctl start nftables" in cmd or "systemctl restart nftables" in cmd
    )
    service = commands.index("install-service")
    final = next(
        i
        for i, cmd in enumerate(commands)
        if "/usr/sbin/nft -f /etc/nftables/ruleset.nft" in cmd
    )
    assert baseline < service < final
    assert state.results[host].error_ops == 0
    baseline_text = uploaded["/etc/nftables/baseline.nft"]
    complete = uploaded["/etc/nftables/ruleset.nft"]
    assert "/etc/nftables/candidate.nft" not in uploaded
    assert 'include "/etc/nftables/baseline.nft"' in complete
    assert "type filter hook" not in complete
    assert "include " not in baseline_text
    assert "22000" not in baseline_text
    assert "tcp dport 22" in baseline_text
    assert "table inet firewall" in baseline_text
    assert "chain output_policy {\n        accept" in baseline_text
    assert 'include "/etc/nftables/local.d/*.nft"' in complete
    assert 'include "/etc/nftables/include.d/*.nft"' in complete
    rules = uploaded["/etc/nftables/include.d/50-syncthing_sync.nft"]
    assert rules.count("tcp dport 22000") == 1
    assert "add rule inet firewall input_new" in rules
    assert "--check -f /etc/nftables/ruleset.nft" in "\n".join(commands)
    assert any(
        cmd.startswith(
            "ln -sfn /etc/nftables/ruleset.nft /run/nftables/active.nft.next"
        )
        and "&& mv -f /run/nftables/active.nft.next /run/nftables/active.nft" in cmd
        for cmd in commands
    )
    assert not any(cmd.startswith("install ") for cmd in commands)


@pytest.mark.parametrize("safety", [False, True])
def test_safety_hatch_is_independent_of_normal_ssh_policy(
    state: State,
    safety: bool,
) -> None:
    """Keep the safety hatch in both policies unless explicitly disabled."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def deploy() -> None:
        with Firewall({"safety_22_hatch": safety, "accept_incoming_ssh": False}):
            pass

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, deploy)
        run_ops(state)
    baseline = uploaded["/etc/nftables/baseline.nft"]
    complete = uploaded["/etc/nftables/ruleset.nft"].replace(
        'include "/etc/nftables/baseline.nft"', baseline
    )
    for policy in (baseline, complete):
        assert ("tcp dport 22" in policy) is safety


def test_exception_does_not_schedule_complete_policy(state: State, host: Host) -> None:
    """A failed context body must not finalise an incomplete plan."""

    def deploy() -> None:
        with Firewall():
            raise ValueError("service configuration failed")

    with pytest.raises(ValueError, match="service configuration failed"):
        add_deploy(state, deploy)
    run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert not any(
        "/usr/sbin/nft -f /etc/nftables/ruleset.nft" in command for command in commands
    )
    assert not any("ln -sfn /etc/nftables/ruleset.nft" in cmd for cmd in commands)


def test_rejects_late_requests_reentry_and_nested_contexts(state: State) -> None:
    """A plan has one host and one collection period."""

    def deploy() -> None:
        firewall = Firewall()
        with firewall:
            with pytest.raises(RuntimeError, match="already"):
                firewall.__enter__()
            with pytest.raises(RuntimeError, match="active"):
                with Firewall():
                    pass
            firewall.allow_port("web", port=443, protocol="tcp")
            with pytest.raises(ValueError, match="conflicting"):
                firewall.allow_port("web", port=80, protocol="tcp")
        with pytest.raises(RuntimeError, match="closed"):
            firewall.allow_port("late", port=80, protocol="tcp")
        with pytest.raises(RuntimeError, match="already"):
            firewall.__enter__()

    add_deploy(state, deploy)


@pytest.mark.parametrize("port", [0, 65536, (200, 100)])
def test_rejects_invalid_ports(state: State, port: int | tuple[int, int]) -> None:
    """Reject invalid requirements before rendering nftables commands."""

    def deploy() -> None:
        with Firewall() as firewall:
            with pytest.raises(ValueError, match="port"):
                firewall.allow_port("bad", port=port, protocol="tcp")

    add_deploy(state, deploy)


def test_ignored_service_failure_keeps_baseline(state: State, host: Host) -> None:
    """Even an ignored error must not activate the collected exceptions."""
    original = FakeConnector.run_shell_command

    def run(self: FakeConnector, command: Any, **kwargs: Any) -> Any:
        success, output = original(self, command, **kwargs)
        return (False if str(command) == "fail-service" else success), output

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.allow_port("web", port=443, protocol="tcp")
            server.shell(commands="fail-service", _ignore_errors=True)

    with patch.object(FakeConnector, "run_shell_command", run):
        add_deploy(state, deploy)
        run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert not any(
        "/usr/sbin/nft -f /etc/nftables/ruleset.nft" in cmd for cmd in commands
    )
    assert not any(
        "ln -sfn /etc/nftables/ruleset.nft /run/nftables/active.nft.next" in cmd
        for cmd in commands
    )
