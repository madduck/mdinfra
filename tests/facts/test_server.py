"""Tests for :mod:`mdinfra.facts.server`."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.inventory import Inventory
from pyinfra.api.state import State
from pyinfra.context import ctx_host

from mdinfra.facts.server import Hostname, UserID

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pyinfra.api.host import Host

HOSTNAME = "web-1"
FQDN = "web-1.example.com"
HOST = f"@fake/{FQDN}"

#: The user ID the fake host reports for the current and the ``www-data`` user.
UID = 1000
WWW_DATA_UID = 33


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


@pytest.fixture
def id_host() -> Iterator[Host]:
    """Return a fake host that reports user IDs, with its context active."""
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (
                    HOST,
                    {
                        # Matchers are substring matches tried in insertion
                        # order, so the more specific one has to come first.
                        "fake_responses": {
                            "id --user www-data": str(WWW_DATA_UID),
                            "id --user": str(UID),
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


def test_user_id_command_is_the_current_user_by_default() -> None:
    """Without arguments the current user's ID is requested."""
    assert UserID().command() == "id --user"


def test_user_id_command_names_the_user_when_asked() -> None:
    """The ``username`` argument switches to that user's query."""
    assert UserID().command(username="www-data") == "id --user www-data"


def test_user_id_process_returns_an_integer() -> None:
    """The printed user ID is converted to an integer."""
    assert UserID().process(["1000"]) == UID


def test_user_id_returns_the_current_user(id_host: Host) -> None:
    """Without arguments the current user's ID is returned."""
    assert id_host.get_fact(UserID) == UID


def test_user_id_returns_the_named_user(id_host: Host) -> None:
    """The ``username`` argument yields that user's ID."""
    assert id_host.get_fact(UserID, username="www-data") == WWW_DATA_UID
