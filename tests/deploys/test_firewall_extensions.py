"""Generic firewall fragments and callbacks after successful application."""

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
_CALLBACK = "/usr/local/libexec/mdinfra/extension/restore"
_RESTORE_UNIT = "mdinfra-nftables-reload-extension.service"
_SECOND_UNIT = "mdinfra-nftables-reload-other.service"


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

    def deploy() -> None:
        with Firewall({"table_name": "custom"}) as firewall:
            firewall.on_reload("other.service", callback=_CALLBACK)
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
                firewall.on_reload("extension.service", callback=_CALLBACK)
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
    restore = f"systemctl restart {_RESTORE_UNIT} {_SECOND_UNIT}"
    assert commands.index(restore) > final
    assert commands.count(restore) == 1
    unit = uploaded["/etc/systemd/system/nftables.service"]
    assert "Before=extension.service other.service\n" in unit
    for action in ("start", "reload"):
        assert f"{POLICY_TOOL} {action} {_RESTORE_UNIT} {_SECOND_UNIT}\n" in unit
    recovery = uploaded[f"/etc/systemd/system/{_RESTORE_UNIT}"]
    assert "After=nftables.service extension.service\n" in recovery
    assert "Requisite=nftables.service\n" in recovery
    assert "Type=oneshot\n" in recovery
    assert f"ExecStart={_CALLBACK} managed\n" in recovery
    assert state.results[host].error_ops == 0


def test_extension_conflicts_and_lifecycle(
    state: State, extension_template: str
) -> None:
    """Reject late registrations, conflicting names, and duplicate callbacks."""
    firewall = Firewall()

    with pytest.raises(RuntimeError, match="closed"):
        firewall.register_fragment("early", template=extension_template)
    with pytest.raises(RuntimeError, match="closed"):
        firewall.on_reload("early.service", callback=_CALLBACK)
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
            firewall.on_reload("extension.service", callback=_CALLBACK)
            with pytest.raises(ValueError, match="conflicting"):
                firewall.on_reload("extension.service", callback=f"{_CALLBACK}-other")
            with pytest.raises(ValueError, match="service"):
                firewall.on_reload("*.service", callback=_CALLBACK)
            with pytest.raises(ValueError, match="path"):
                firewall.on_reload("other.service", callback="relative/path")
            for filename in ("../extension.conf", "extension.txt"):
                with pytest.raises(ValueError, match="filename"):
                    firewall.register_service_drop_in(
                        filename, template="unused.j2", context={}
                    )
            for _ in range(2):
                firewall.register_service_drop_in(
                    "extension.conf",
                    template="docker/sync-wanted.conf.j2",
                    context={"sync_unit": "example.service"},
                )
            with pytest.raises(ValueError, match="conflicting"):
                firewall.register_service_drop_in(
                    "extension.conf",
                    template="docker/sync-wanted.conf.j2",
                    context={"sync_unit": "another.service"},
                )
        with pytest.raises(RuntimeError, match="closed"):
            firewall.on_reload("late.service", callback=_CALLBACK)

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

    def deploy() -> None:
        with Firewall() as firewall:
            firewall.on_reload("extension.service", callback=_CALLBACK)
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
        f"systemctl restart {_RESTORE_UNIT}"
        not in cast(FakeConnector, host.connector).executed_commands
    )
