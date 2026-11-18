"""Reconcile complete firewall requests even when file contents do not change."""

# Execute only generated symlink commands against temporary paths.
import subprocess  # nosec B404
from pathlib import Path
from typing import Any
from unittest.mock import patch

from pyinfra.api.deploy import add_deploy
from pyinfra.api.operations import run_ops
from pyinfra.connectors.fake import FakeConnector

from mdinfra.firewall import Firewall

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
    assert commands.count("/usr/sbin/nft -f /etc/nftables/ruleset.nft") == 1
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
    assert commands.count("/usr/sbin/nft -f /etc/nftables/ruleset.nft") == 1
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
    application = commands.index("/usr/sbin/nft -f /etc/nftables/ruleset.nft")
    assert removal < application


def test_policy_selection_uses_atomic_symlinks(tmp_path: Path) -> None:
    """Select baseline, complete policy, then baseline again without copying."""
    state = _state()

    def deploy() -> None:
        with Firewall():
            pass

    add_deploy(state, deploy)
    run_ops(state)
    selections = [cmd for cmd in _commands(state) if cmd.startswith("ln -sfn ")]
    assert len(selections) == 2
    assert any("mkdir -p /run/nftables" in cmd for cmd in _commands(state))
    configuration = tmp_path / "etc"
    runtime = tmp_path / "run"
    configuration.mkdir()
    runtime.mkdir()
    (configuration / "baseline.nft").write_text("baseline\n", encoding="utf-8")
    (configuration / "ruleset.nft").write_text("complete\n", encoding="utf-8")
    for command, expected in zip(
        [*selections, selections[0]],
        ["baseline.nft", "ruleset.nft", "baseline.nft"],
        strict=True,
    ):
        command = command.replace("/etc/nftables", str(configuration)).replace(
            "/run/nftables", str(runtime)
        )
        subprocess.run(["sh", "-ec", command], check=True)  # nosec B603, B607
        active = runtime / "active.nft"
        assert active.is_symlink()
        assert active.readlink() == configuration / expected
        assert active.read_text(encoding="utf-8") == (
            "complete\n" if expected == "ruleset.nft" else "baseline\n"
        )
        assert not (runtime / "active.nft.next").exists()
