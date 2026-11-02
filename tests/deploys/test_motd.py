from typing import cast

from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.deploys import motd

# RESPONSES = {"uname -s": "Linux"}


def test_motd_ensure(state: State, host: Host) -> None:
    add_deploy(state, motd.ensure)
    run_ops(state)

    assert state.results[host].success_ops == 4
    assert state.results[host].error_ops == 0

    _ = cast(FakeConnector, host.connector)
