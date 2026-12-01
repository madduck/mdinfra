"""Generic firewall fragments and operations after successful application."""

from collections.abc import Callable
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.exceptions import PyinfraError
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput
from pyinfra.operations import server

from mdinfra.contexts.firewall import Firewall
from mdinfra.nftables import POLICY_TOOL

RESPONSES = {"fake_responses": {f"{POLICY_TOOL} publish": "policy-applied"}}


@pytest.fixture
def extension_template(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Supply a local template that uses both firewall and caller variables."""
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "extension.j2").write_text(
        "table inet {{ table_name }} {\n"
        "    chain {{ input_chain_name }} { udp dport {{ port }} accept; }\n"
        "}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    return "extension.j2"


def test_renders_fragments_once_and_runs_callbacks_after_application(
    state: State, host: Host, extension_template: str
) -> None:
    """Render service-neutral fragments and defer callbacks until final apply."""
    uploaded: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    def restore(policy_loaded: Callable[[], bool]) -> None:
        server.shell(commands="restore-extension-state", _if=policy_loaded)

    def deploy() -> None:
        with Firewall({"table_name": "custom"}) as firewall:
            assert firewall.template_context == {
                "table_name": "custom",
                "input_chain_name": "input_new",
            }
            for _ in range(2):
                firewall.register_fragment(
                    "extension/access",
                    template=extension_template,
                    context={"port": 9000},
                    priority=30,
                )
                firewall.after_apply("extension/restore", restore)
            server.shell(commands="configure-extension")

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, deploy)
        run_ops(state)
    assert uploaded["/etc/nftables/include.d/30-extension_access.nft"] == (
        "# Managed by mdinfra\n"
        "table inet custom {\n    chain input_new { udp dport 9000 accept; }\n}\n"
    )
    commands = cast(FakeConnector, host.connector).executed_commands
    final = commands.index(f"{POLICY_TOOL} publish")
    assert commands.index("configure-extension") < final
    assert commands.index("restore-extension-state") > final
    assert commands.count("restore-extension-state") == 1
    assert state.results[host].error_ops == 0


def test_extension_conflicts_and_lifecycle(
    state: State, extension_template: str
) -> None:
    """Reject late registrations, conflicting names, and duplicate callbacks."""
    firewall = Firewall()

    def restore(policy_loaded: Callable[[], bool]) -> None:
        server.shell(commands="restore-extension", _if=policy_loaded)

    def other_restore(policy_loaded: Callable[[], bool]) -> None:
        server.shell(commands="other-restore-extension", _if=policy_loaded)

    with pytest.raises(RuntimeError, match="closed"):
        firewall.register_fragment("early", template=extension_template)
    with pytest.raises(RuntimeError, match="closed"):
        firewall.after_apply("early", restore)
    with pytest.raises(RuntimeError, match="closed"):
        firewall.register_service_drop_in(
            "early.conf", template="unused.j2", context={}
        )

    def deploy() -> None:
        with firewall:
            firewall.register_fragment(
                "extension/access", template=extension_template, context={"port": 9000}
            )
            with pytest.raises(ValueError, match="conflicting"):
                firewall.register_fragment(
                    "extension/access",
                    template=extension_template,
                    context={"port": 9001},
                )
            with pytest.raises(ValueError, match="conflicting"):
                firewall.register_fragment(
                    "extension/access",
                    template=extension_template,
                    context={"port": 9000},
                    priority=30,
                )
            with pytest.raises(ValueError, match="conflicting"):
                firewall.register_fragment(
                    "extension_access",
                    template=extension_template,
                    context={"port": 9001},
                )
            with pytest.raises(ValueError, match="conflicting"):
                firewall.allow_port("extension/access", port=9000, protocol="udp")
            firewall.after_apply("extension/restore", restore)
            with pytest.raises(ValueError, match="conflicting"):
                firewall.after_apply("extension/restore", other_restore)
            for filename in ("../extension.conf", "extension.txt"):
                with pytest.raises(ValueError, match="filename"):
                    firewall.register_service_drop_in(
                        filename, template="unused.j2", context={}
                    )
            for _ in range(2):
                firewall.register_service_drop_in(
                    "extension.conf",
                    template="docker/sync-wanted.conf.j2",
                    context={"full_flush": False},
                )
            with pytest.raises(ValueError, match="conflicting"):
                firewall.register_service_drop_in(
                    "extension.conf",
                    template="docker/sync-wanted.conf.j2",
                    context={"full_flush": True},
                )
        with pytest.raises(RuntimeError, match="closed"):
            firewall.after_apply("late", restore)

    add_deploy(state, deploy)


@pytest.mark.parametrize("priority", [-1, 100])
def test_rejects_invalid_priority(state: State, priority: int) -> None:
    """Keep fragment filenames in the supported ordering range."""

    def deploy() -> None:
        with Firewall() as firewall:
            with pytest.raises(ValueError, match="priority"):
                firewall.register_fragment(
                    "invalid", template="unused.j2", priority=priority
                )

    add_deploy(state, deploy)


def test_rejects_collision_with_builtin_fragment(state: State) -> None:
    """An extension cannot replace a built-in rule file."""

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.register_fragment(
                "ssh", template="nftables/accounting.j2", priority=20
            )

    with pytest.raises(ValueError, match="conflicting"):
        add_deploy(state, deploy)


@pytest.mark.parametrize("outcome", ["ignored", "publication", "unchanged"])
def test_callbacks_require_a_successful_load(
    state: State, host: Host, outcome: str
) -> None:
    """Skip callbacks when publication fails, is skipped or finds no changes."""
    original = FakeConnector.run_shell_command

    def run(self: FakeConnector, command: Any, **kwargs: Any) -> Any:
        success, output = original(self, command, **kwargs)
        if str(command) == "failed-service":
            return False, output
        if str(command) == f"{POLICY_TOOL} publish":
            if outcome == "publication":
                return False, output
            if outcome == "unchanged":
                return True, CommandOutput([])
        return success, output

    def restore(policy_loaded: Callable[[], bool]) -> None:
        server.shell(commands="restore-extension-state", _if=policy_loaded)

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.after_apply("extension/restore", restore)
            if outcome == "ignored":
                server.shell(commands="failed-service", _ignore_errors=True)

    with patch.object(FakeConnector, "run_shell_command", run):
        add_deploy(state, deploy)
        if outcome == "publication":
            with pytest.raises(PyinfraError, match="No hosts remaining"):
                run_ops(state)
        else:
            run_ops(state)
    assert (
        "restore-extension-state"
        not in cast(FakeConnector, host.connector).executed_commands
    )
