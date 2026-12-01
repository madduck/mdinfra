"""Exercise the blocklist deploy with the real firewall context."""

from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import blocklist
from mdinfra.nftables import POLICY_TOOL

RESPONSES = {"fake_responses": {f"{POLICY_TOOL} publish": "policy-applied"}}
_UNIT = "mdinfra-nftables-reload-mdinfra-blocklist.service"
_RESTORE = "/usr/local/libexec/mdinfra/blocklist/restore-nftables"


@pytest.mark.parametrize("full", [False, True])
def test_registers_fragment_command_and_recovery(
    state: State, host: Host, full: bool
) -> None:
    """Use a separate table and replace only chains owned by the blocklist."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def deploy() -> None:
        with Firewall({"table_name": "hostfw", "enforce_entire_ruleset": full}) as fw:
            blocklist.ensure(firewall=fw)

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, deploy)
        run_ops(state)

    fragment = uploaded["/etc/nftables/include.d/05-blocklist.nft"]
    assert "table inet blocklist {" in fragment
    assert "hostfw" not in fragment
    assert "delete table" not in fragment and "flush table" not in fragment
    assert {
        line for line in fragment.splitlines() if line.startswith("flush chain ")
    } == {
        f"flush chain inet blocklist {chain}"
        for chain in (
            "block_policy",
            "blocklist_allowed",
            "blocklist_input",
            "blocklist_forward",
        )
    }
    assert {
        line for line in fragment.splitlines() if line.startswith("flush set ")
    } == {"flush set inet blocklist allowlist4", "flush set inet blocklist allowlist6"}
    for hook in ("input", "forward"):
        assert f"chain blocklist_{hook} {{" in fragment
        assert (
            f"type filter hook {hook} priority filter - 2; policy accept;" in fragment
        )
    assert fragment.count("ip saddr @blocklist4 jump block_policy") == 2
    assert fragment.count("ip6 saddr @blocklist6 jump block_policy") == 2
    assert "ip saddr @allowlist4 goto blocklist_allowed" in fragment
    assert "ip6 saddr @allowlist6 goto blocklist_allowed" in fragment
    assert "return" in fragment
    assert "127.0.0.0/8" in fragment and "::1" in fragment
    assert "blocklist" not in uploaded["/etc/nftables/baseline.nft"]
    ban = uploaded["/usr/local/sbin/ban"]
    assert ban.startswith("#!/usr/bin/python3\n# Managed by mdinfra\n")
    assert 'TABLE = "blocklist"' in ban
    assert 'Path("/var/lib/mdinfra/blocklist")' in ban
    assert "exec /usr/local/sbin/ban --restore" in uploaded[_RESTORE]
    scope = "full" if full else "managed"
    assert f"ExecStart={_RESTORE} {scope}\n" in uploaded[f"/etc/systemd/system/{_UNIT}"]
    service = uploaded["/etc/systemd/system/nftables.service"]
    assert f"ExecReload={POLICY_TOOL} reload {_UNIT}\n" in service
    commands = cast(FakeConnector, host.connector).executed_commands
    assert any(" install python3" in cmd for cmd in commands)
    assert "chmod 755 /usr/local/sbin/ban" in commands
    assert "chmod 700 /var/lib/mdinfra/blocklist" in commands
    assert commands.index(f"{POLICY_TOOL} publish") < commands.index(
        f"systemctl restart {_UNIT}"
    )


def test_rejects_reuse_as_host_firewall_table(state: State) -> None:
    """Keep the host firewall and blocklist table names distinct."""

    def deploy() -> None:
        with Firewall({"table_name": "blocklist"}) as fw:
            blocklist.ensure(firewall=fw)

    with pytest.raises(ValueError, match="dedicated blocklist table"):
        add_deploy(state, deploy)
