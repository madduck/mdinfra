"""Tests for :mod:`mdinfra.facts.systemd`."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.inventory import Inventory
from pyinfra.api.state import State
from pyinfra.context import ctx_host

from mdinfra.facts.systemd import Enabled

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pyinfra.api.host import Host

HOST = "@fake/systemd"


def _host(responses: dict[str, str]) -> Iterator[Host]:
    """Return a fake host that answers with the given command responses.

    Args:
        responses: A mapping of command substrings to their output.

    Yields:
        The fake host, with its context active.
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
    host = state.inventory.get_host(HOST)
    with ctx_host.use(host):
        yield host


@pytest.fixture
def masked_host() -> Iterator[Host]:
    """Return a fake host whose unit reports as masked."""
    yield from _host({"is-enabled": "masked"})


@pytest.fixture
def enabled_host() -> Iterator[Host]:
    """Return a fake host whose unit reports as enabled."""
    yield from _host({"is-enabled": "enabled"})


def test_enabled_command_queries_is_enabled() -> None:
    """The command asks systemctl whether the unit is enabled."""
    command = Enabled().command("ssh.service").get_raw_value()

    assert "systemctl" in command
    assert "is-enabled" in command
    assert "ssh.service" in command


def test_enabled_command_uses_user_mode() -> None:
    """The ``user_mode`` flag switches to the per-user manager."""
    command = Enabled().command("ssh.service", user_mode=True).get_raw_value()

    assert "systemctl --user" in command


def test_enabled_process_returns_masked() -> None:
    """The ``masked`` output is returned verbatim."""
    assert Enabled().process(["masked"]) == "masked"


def test_enabled_process_returns_enabled() -> None:
    """The ``enabled`` output is returned verbatim."""
    assert Enabled().process(["enabled"]) == "enabled"


def test_enabled_process_strips_whitespace() -> None:
    """Trailing whitespace is stripped from the output."""
    assert Enabled().process(["masked\n"]) == "masked"


def test_enabled_process_returns_empty_for_no_output() -> None:
    """No output yields an empty string."""
    assert Enabled().process([]) == ""


def test_enabled_requires_systemctl() -> None:
    """The fact depends on the ``systemctl`` command."""
    assert Enabled().requires_command("ssh.service") == "systemctl"


def test_enabled_is_masked_for_a_masked_unit(masked_host: Host) -> None:
    """A masked unit is reported as masked."""
    assert masked_host.get_fact(Enabled, unit="ssh.service") == "masked"


def test_enabled_is_enabled_for_an_enabled_unit(enabled_host: Host) -> None:
    """An enabled unit is reported as enabled."""
    assert enabled_host.get_fact(Enabled, unit="ssh.service") == "enabled"
