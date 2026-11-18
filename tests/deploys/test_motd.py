"""Tests for the login message and its executable hook."""

from typing import Any, cast
from unittest.mock import patch

from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.deploys import motd


def test_motd_installs_root_owned_hook_and_separate_cache(
    state: State, host: Host
) -> None:
    """Keep executable code under root ownership and cache data writable."""
    uploads: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        connector: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploads[remote_filename] = filename.getvalue()
        return original(connector, filename, remote_filename, **kwargs)

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, motd.ensure)
        run_ops(state)

    hook = "/etc/update-motd.d/50-mdinfra"
    assert uploads[hook].splitlines()[0] == "#!/bin/sh"
    assert "/var/cache/mdinfra/motd" in uploads[hook]
    assert uploads["/var/cache/mdinfra/motd"] == "upstream\n"
    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"chmod 755 {hook}" in commands
    assert f"chown root:root {hook}" in commands
    assert "chown root:root /etc/update-motd.d" in commands
    assert "chown mdinfra:nogroup /var/cache/mdinfra" in commands
