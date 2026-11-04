"""Tests for :mod:`mdinfra.facts.server`."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.inventory import Inventory
from pyinfra.api.state import State
from pyinfra.context import ctx_host

from mdinfra.facts.server import Hostname

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pyinfra.api.host import Host

HOSTNAME = "web-1"
FQDN = "web-1.example.com"
HOST = f"@fake/{FQDN}"


@pytest.fixture
def state() -> State:
    """Return a connected state whose fake host reports a hostname."""
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (
                    HOST,
                    {
                        # Matchers are substring matches tried in insertion
                        # order, so the more specific one has to come first.
                        "fake_responses": {
                            "hostname --fqdn": FQDN,
                            "hostname": HOSTNAME,
                        },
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


@pytest.fixture
def host(state: State) -> Iterator[Host]:
    """Return the fake host, with its context active."""
    host = state.inventory.get_host(HOST)
    with ctx_host.use(host):
        yield host


def test_hostname_command_is_short_by_default() -> None:
    """Without arguments the short hostname is requested."""
    assert Hostname().command() == "hostname"


def test_hostname_command_is_fqdn_when_asked() -> None:
    """The ``fqdn`` flag switches to the fully-qualified query."""
    assert Hostname().command(fqdn=True) == "hostname --fqdn"


def test_hostname_process_takes_the_first_line() -> None:
    """Only the first line of the output is the hostname."""
    assert Hostname().process(["web-1", "extra"]) == "web-1"


def test_hostname_returns_the_short_hostname(host: Host) -> None:
    """Without arguments the short hostname is returned."""
    assert host.get_fact(Hostname) == HOSTNAME


def test_hostname_returns_the_fqdn_when_asked(host: Host) -> None:
    """The ``fqdn`` flag yields the fully-qualified domain name."""
    assert host.get_fact(Hostname, fqdn=True) == FQDN
