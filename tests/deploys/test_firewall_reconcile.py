"""Reconcile complete firewall requests even when file contents do not change."""

from typing import Any
from unittest.mock import patch

from pyinfra.api.deploy import add_deploy
from pyinfra.api.operations import run_ops
from pyinfra.connectors.fake import FakeConnector

from mdinfra.firewall import Firewall

from .test_nftables import _commands, _state


def test_unchanged_files_still_apply_both_policies() -> None:
    """The runtime baseline must be replaced even when candidate files match."""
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
    assert commands.count("/usr/sbin/nft -f /etc/nftables/candidate.nft") == 1
    assert "systemctl daemon-reload" not in commands


def test_removes_stale_request_before_complete_application() -> None:
    """A removed requirement cannot survive as an unmanaged include."""
    stale = "/etc/nftables/include.d/50-removed.nft"
    state = _state(found=stale)

    def deploy() -> None:
        with Firewall({"enforce_include_dir": False}):
            pass

    add_deploy(state, deploy)
    run_ops(state)
    commands = _commands(state)
    removal = next(
        i for i, command in enumerate(commands) if command == f"rm -f {stale}"
    )
    application = commands.index("/usr/sbin/nft -f /etc/nftables/candidate.nft")
    assert removal < application
