"""Reconcile complete firewall requests even when file contents do not change."""

from typing import Any
from unittest.mock import patch

from pyinfra.api.command import StringCommand
from pyinfra.api.deploy import add_deploy
from pyinfra.api.operations import run_ops
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput, OutputLine

from mdinfra.firewall import Firewall
from mdinfra.nftables import INCLUDE_DIR, POLICY_TOOL

from .nftables_support import executed_commands as _commands
from .nftables_support import fake_state as _state


def test_unchanged_files_still_apply_both_policies() -> None:
    """Replace the runtime baseline even when complete-policy files match."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.allow_port("web", port=443, protocol="tcp")

    with patch.object(FakeConnector, "put_file", upload):
        first = _state()
        add_deploy(first, deploy)
        run_ops(first)
        second = _state(contents=uploaded.copy())
        uploaded.clear()
        add_deploy(second, deploy)
        run_ops(second)
    assert uploaded == {}
    commands = _commands(second)
    assert commands.count("systemctl restart nftables.service") == 1
    assert commands.count(f"{POLICY_TOOL} publish") == 1
    assert "systemctl daemon-reload" not in commands


def test_batch_writes_only_a_changed_last_file() -> None:
    """A change after matching fragments still uploads with the right metadata."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.allow_port("web", port=443, protocol="tcp")

    with patch.object(FakeConnector, "put_file", upload):
        first = _state()
        add_deploy(first, deploy)
        run_ops(first)
        expected = uploaded["/etc/nftables/ruleset.nft"]
        contents = uploaded.copy()
        contents["/etc/nftables/ruleset.nft"] = "# old wrapper\n"
        second = _state(contents=contents)
        uploaded.clear()
        add_deploy(second, deploy)
        run_ops(second)
    assert uploaded == {"/etc/nftables/ruleset.nft": expected}
    commands = _commands(second)
    assert "chmod 660 /etc/nftables/ruleset.nft" in commands
    assert "chown root:adm /etc/nftables/ruleset.nft" in commands
    assert commands.count(f"{POLICY_TOOL} publish") == 1
    assert "systemctl daemon-reload" not in commands


def test_removes_stale_request_before_complete_application() -> None:
    """Remove unmanaged includes even if only root can list them."""
    stale = f"{INCLUDE_DIR}/50-removed.nft"
    state = _state(found=stale)
    original = FakeConnector.run_shell_command

    def run(
        self: FakeConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if f"find {INCLUDE_DIR} " in str(command) and not kwargs.get("_sudo"):
            # Pyinfra's find ends with `|| true`, so the error returns no paths.
            return True, CommandOutput(
                [OutputLine("stderr", f"find: {INCLUDE_DIR}: Permission denied")]
            )
        return original(self, command, **kwargs)

    def deploy() -> None:
        with Firewall():
            pass

    with patch.object(FakeConnector, "run_shell_command", run):
        add_deploy(state, deploy)
        run_ops(state)
    commands = _commands(state)
    removal = f"rm -f {stale}"
    assert removal in commands
    assert commands.index(removal) < commands.index(f"{POLICY_TOOL} publish")
