"""Tests for the Syncthing package and firewall deployment."""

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
from pyinfra.operations import files, systemd

from mdinfra.deploys import syncthing
from tests import template_env

HOST = "@fake/syncthing"
RULE = "/etc/nftables/include.d/50-syncthing.nft"


def _state(content: str | None = None) -> State:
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
            "user=root group=adm mode=-rw-rw---- "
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
                        "nftables": {"unexpected_host_data": True},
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
    """Run operations and return the commands sent to the fake host."""
    run_ops(state)
    host = state.inventory.get_host(HOST)
    assert state.results[host].error_ops == 0
    return cast(FakeConnector, host.connector).executed_commands


def test_installs_package_and_rule() -> None:
    """Install the package and include without managing a Syncthing service."""
    state = _state()
    with patch.object(systemd, "service", wraps=systemd.service) as service:
        add_deploy(state, syncthing.ensure)
        commands = _commands(state)

    assert any("apt-get" in cmd and " install syncthing" in cmd for cmd in commands)
    assert "mkdir -p /etc/nftables/include.d" in commands
    assert "chown root:adm /etc/nftables/include.d" in commands
    assert "chmod 770 /etc/nftables/include.d" in commands
    assert f"chmod 660 {RULE}" in commands
    assert f"chown root:adm {RULE}" in commands
    assert any("systemctl restart nftables.service" in cmd for cmd in commands)
    service.assert_called_once_with(
        name="Reload the Syncthing firewall rules",
        service="nftables.service",
        restarted=True,
        _sudo=True,
    )


@pytest.mark.parametrize("table_name", [None, "firewall"])
@pytest.mark.parametrize("input_new_chain", [None, "incoming"])
def test_passes_arguments_to_template(
    table_name: str | None, input_new_chain: str | None
) -> None:
    """Render the include with independent explicit arguments or defaults."""
    arguments = {
        key: value
        for key, value in {
            "table_name": table_name,
            "input_new_chain": input_new_chain,
        }.items()
        if value is not None
    }
    state = _state()
    with patch.object(files, "template", wraps=files.template) as template:
        add_deploy(state, syncthing.ensure, **arguments)
        _commands(state)

    template.assert_called_once()
    context = template.call_args.kwargs
    assert context["dest"] == RULE
    assert context["table_name"] == (table_name or "filter")
    assert context["input_new_chain"] == (input_new_chain or "input_new")


@pytest.mark.parametrize("changed", [False, True])
def test_restarts_only_for_changed_rule(changed: bool) -> None:
    """Restart nftables only when the include changes."""
    content = (
        "# Old rule\n"
        if changed
        else template_env.get_template("syncthing/rule.j2").render(
            table_name="filter",
            input_new_chain="input_new",
        )
    )
    state = _state(content)
    add_deploy(state, syncthing.ensure)
    commands = _commands(state)

    assert (
        any("systemctl restart nftables.service" in cmd for cmd in commands) == changed
    )
