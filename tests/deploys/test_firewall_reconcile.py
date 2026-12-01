"""Reconcile complete firewall requests even when file contents do not change."""

from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import pytest
from pyinfra.api.command import StringCommand
from pyinfra.api.deploy import add_deploy
from pyinfra.api.operations import run_ops
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput, OutputLine
from pyinfra.operations import server

from mdinfra.contexts.firewall import Firewall
from mdinfra.nftables import INCLUDE_DIR, POLICY_TOOL

from .nftables_support import executed_commands as _commands
from .nftables_support import fake_state as _state


@pytest.mark.parametrize("current", [False, True])
def test_unchanged_files_only_publish_if_needed(
    current: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """Publish only when the snapshot does not match or is not active."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def restore(policy_loaded: Callable[[], bool]) -> None:
        server.shell(commands="restore-integration", _if=policy_loaded)

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.allow_port("web", port=443, protocol="tcp")
            firewall.after_apply("restore", restore)

    with patch.object(FakeConnector, "put_file", upload):
        first = _state()
        add_deploy(first, deploy)
        run_ops(first)
        second = _state(contents=uploaded.copy(), policy_current=current)
        uploaded.clear()
        add_deploy(second, deploy)
        caplog.clear()
        run_ops(second)
    assert uploaded == {}
    commands = _commands(second)
    assert commands.count(f"{POLICY_TOOL} publish") == (0 if current else 1)
    assert commands.count(f"{POLICY_TOOL} check-current") == 1
    assert "systemctl enable nftables.service" in commands
    assert "systemctl restart nftables.service" not in commands
    assert "systemctl daemon-reload" not in commands
    assert "restore-integration" not in commands
    info = [
        record.getMessage() for record in caplog.records if record.levelname == "INFO"
    ]
    start = next(
        i
        for i, line in enumerate(info)
        if "Starting operation:" in line and "Validate, apply, and select" in line
    )
    assert ("No changes" if current else "Success") in info[start + 1]


@pytest.mark.parametrize("unit_drop_in", [False, True])
def test_batch_writes_only_a_changed_last_file(unit_drop_in: bool) -> None:
    """Write just the changed file and reload systemd only for a unit change."""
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
            firewall.register_service_drop_in(
                "docker-nftables-sync.conf",
                template="docker/sync-wanted.conf.j2",
                context={"full_flush": False},
            )

    with patch.object(FakeConnector, "put_file", upload):
        first = _state()
        add_deploy(first, deploy)
        run_ops(first)
        path = (
            "/etc/systemd/system/nftables.service.d/docker-nftables-sync.conf"
            if unit_drop_in
            else "/etc/nftables/ruleset.nft"
        )
        expected = uploaded[path]
        contents = uploaded.copy()
        contents[path] = "# old contents\n"
        second = _state(contents=contents)
        uploaded.clear()
        add_deploy(second, deploy)
        run_ops(second)
    assert uploaded == {path: expected}
    commands = _commands(second)
    mode, group = ("644", "root") if unit_drop_in else ("660", "adm")
    assert f"chmod {mode} {path}" in commands
    assert f"chown root:{group} {path}" in commands
    assert commands.count(f"{POLICY_TOOL} publish") == 1
    assert commands.count("systemctl daemon-reload") == int(unit_drop_in)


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
    assert (
        commands.index(removal)
        < commands.index(f"{POLICY_TOOL} check-current")
        < commands.index(f"{POLICY_TOOL} publish")
    )
