import pytest
from _pytest.fixtures import FixtureRequest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.host import Host
from pyinfra.api.inventory import Inventory
from pyinfra.api.state import State


@pytest.fixture
def hostname(request: FixtureRequest) -> str:
    return f"@fake/{request.node.get_closest_marker('hostname') or 'test'}"


@pytest.fixture
def inventory(request: FixtureRequest, hostname: str) -> Inventory:
    return Inventory(  # type: ignore[no-untyped-call]
        (
            [(hostname, getattr(request.module, "RESPONSES", {}))],
            {
                "fake_delay": 0,
                "fake_delay_jitter": 0,
            },
        )
    )


@pytest.fixture
def state(inventory: Inventory) -> State:
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    return state


@pytest.fixture
def host(inventory: Inventory, hostname: str) -> Host:
    return inventory.get_host(hostname)
