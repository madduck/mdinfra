"""Tests for :mod:`mdinfra.operations.systemd`."""

from __future__ import annotations

from typing import cast

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.operations import server

from mdinfra.operations import systemd

HOST = "@fake/systemd"
UNIT = "apt-daily.timer"


@pytest.fixture
def state_masked() -> State:
    """Return a state whose unit reports as masked."""
    return _state({"is-enabled": "masked"})


@pytest.fixture
def state_enabled() -> State:
    """Return a state whose unit reports as enabled."""
    return _state({"is-enabled": "enabled"})


def _state(responses: dict[str, str]) -> State:
    """Return a connected state for a fake host.

    Args:
        responses: A mapping of command substrings to their output.

    Returns:
        A connected state whose single fake host answers with the responses.
    """
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (
                    HOST,
                    {
                        "fake_responses": responses,
                        "fake_delay": 0,
                        "fake_delay_jitter": 0,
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
    """Return the commands the fake connector has executed.

    Args:
        state: The state whose host to inspect.

    Returns:
        The list of executed command strings.
    """
    host = state.inventory.get_host(HOST)
    return cast(FakeConnector, host.connector).executed_commands


def _masks(state: State) -> list[str]:
    """Return the executed commands that call ``systemctl mask``.

    Args:
        state: The state whose host to inspect.

    Returns:
        The executed mask commands.
    """
    return [cmd for cmd in _commands(state) if " mask " in cmd]


def _unmasks(state: State) -> list[str]:
    """Return the executed commands that call ``systemctl unmask``.

    Args:
        state: The state whose host to inspect.

    Returns:
        The executed unmask commands.
    """
    return [cmd for cmd in _commands(state) if " unmask " in cmd]


def test_mask_masks_an_unmasked_unit(state_enabled: State) -> None:
    """A unit that is not masked is masked."""
    add_deploy(state_enabled, systemd.mask, UNIT)
    run_ops(state_enabled)

    masks = _masks(state_enabled)
    assert len(masks) == 1
    assert "systemctl mask" in masks[0]
    assert UNIT in masks[0]


def test_mask_skips_an_already_masked_unit(state_masked: State) -> None:
    """A unit that is already masked is left alone."""
    add_deploy(state_masked, systemd.mask, UNIT)
    run_ops(state_masked)

    assert _masks(state_masked) == []


def test_unmask_unmasks_a_masked_unit(state_masked: State) -> None:
    """A masked unit is unmasked."""
    add_deploy(state_masked, systemd.unmask, UNIT)
    run_ops(state_masked)

    unmasks = _unmasks(state_masked)
    assert len(unmasks) == 1
    assert "systemctl unmask" in unmasks[0]
    assert UNIT in unmasks[0]


def test_unmask_skips_an_unmasked_unit(state_enabled: State) -> None:
    """A unit that is not masked is left alone."""
    add_deploy(state_enabled, systemd.unmask, UNIT)
    run_ops(state_enabled)

    assert _unmasks(state_enabled) == []


def test_mask_uses_user_mode() -> None:
    """The ``user_mode`` flag is passed through to the command."""
    state = _state({"is-enabled": "enabled"})
    add_deploy(state, systemd.mask, UNIT, user_mode=True)
    run_ops(state)

    masks = _masks(state)
    assert len(masks) == 1
    assert "systemctl --user mask" in masks[0]


@pytest.mark.parametrize("changed", [False, True])
def test_reload_if_changed_waits_for_the_unit_writes(changed: bool) -> None:
    """Reload once if any of the writes changes, and then only after the writes."""
    state = _state({})

    def deploy() -> None:
        first = server.shell(commands="write-first-unit", _if=lambda: False)
        second = server.shell(commands="write-second-unit", _if=lambda: changed)
        systemd.reload_if_changed(first, second, name="Load example units")

    add_deploy(state, deploy)
    run_ops(state)

    commands = _commands(state)
    deploy_commands = [
        cmd
        for cmd in commands
        if cmd.startswith("write-") or cmd == "systemctl daemon-reload"
    ]
    assert deploy_commands == (
        ["write-second-unit", "systemctl daemon-reload"] if changed else []
    )
