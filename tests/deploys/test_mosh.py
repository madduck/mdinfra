"""Tests for the mosh deployment."""

from __future__ import annotations

import hashlib
import re
from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.operations import files

from mdinfra.deploys import mosh
from mdinfra.nftables import NftablesConfig
from tests import template_env

HOST = "@fake/mosh"
RULE = "/etc/nftables/include.d/21-mosh.nft"


def _state(
    nftables_data: dict[str, Any] | None = None,
    content: str | None = None,
) -> State:
    """Return a connected fake host with optional existing rule content."""
    responses: dict[Any, Any] = {
        "dpkg --version": "dpkg",
        "dpkg -l": "",
        "systemctl show --all --property Id --property SubState": (
            "Id=nftables.service\nSubState=running"
        ),
    }
    if content is not None:
        checksum = hashlib.sha1(content.encode(), usedforsecurity=False).hexdigest()
        responses[f"sha1sum {RULE}"] = f"{checksum}  {RULE}"
        responses[re.compile(rf"stat .*{re.escape(RULE)}")] = (
            "user=root group=adm mode=-r--r----- "
            f"atime=0 mtime=0 ctime=0 size={len(content.encode())} '{RULE}'"
        )
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (
                    HOST,
                    {
                        "fake_responses": responses,
                        "fake_delay": 0,
                        "fake_delay_jitter": 0,
                        "nftables": nftables_data or {},
                    },
                )
            ],
            {},
        )
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    return state


def _commands(state: State) -> list[str]:
    """Run planned operations and return the commands sent to the fake host."""
    run_ops(state)
    host = state.inventory.get_host(HOST)
    assert state.results[host].error_ops == 0
    return cast(FakeConnector, host.connector).executed_commands


def test_installs_package_and_rule() -> None:
    """Install mosh and its read-only firewall include, then restart nftables."""
    state = _state()
    add_deploy(state, mosh.ensure)
    commands = _commands(state)

    assert any("apt-get" in cmd and " install mosh" in cmd for cmd in commands)
    assert "mkdir -p /etc/nftables/include.d" in commands
    assert "chown root:adm /etc/nftables/include.d" in commands
    assert "chmod 770 /etc/nftables/include.d" in commands
    assert f"chmod 440 {RULE}" in commands
    assert f"chown root:adm {RULE}" in commands
    assert any("systemctl restart nftables.service" in cmd for cmd in commands)
    assert not any("systemctl daemon-reload" in cmd for cmd in commands)


def test_uses_configured_table_and_template_operation() -> None:
    """Render the rule through pyinfra with the shared firewall configuration."""
    state = _state({"table_name": "firewall"})
    with patch.object(files, "template", wraps=files.template) as template:
        add_deploy(state, mosh.ensure)
        _commands(state)

    template.assert_called_once()
    assert template.call_args.kwargs["dest"] == RULE
    assert template.call_args.kwargs["config"].table_name == "firewall"


@pytest.mark.parametrize("autoreload", [False, True])
@pytest.mark.parametrize("changed", [False, True])
def test_restarts_only_for_changed_rule_when_autoreload_enabled(
    autoreload: bool, changed: bool
) -> None:
    """Matching rules and disabled autoreload do not restart the firewall."""
    content = (
        "# Old rule\n"
        if changed
        else template_env.get_template("mosh/rule.j2").render(config=NftablesConfig())
    )
    state = _state({"autoreload": autoreload}, content=content)
    add_deploy(state, mosh.ensure)
    commands = _commands(state)

    assert any("systemctl restart nftables.service" in cmd for cmd in commands) == (
        changed and autoreload
    )


def test_rejects_disabled_ssh_rule() -> None:
    """Reject a firewall configuration that does not define the SSH sets."""
    state = _state({"accept_incoming_ssh": False})
    with pytest.raises(ValueError, match="mosh requires nftables.accept_incoming_ssh"):
        add_deploy(state, mosh.ensure)

    assert not any("apt-get" in cmd for cmd in _commands(state))
