"""Test the shared file operations without a deployment."""

from io import StringIO
from typing import Any, cast

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.operations import files


@pytest.mark.parametrize(
    ("kwargs", "owner", "mode"),
    [
        ({}, "root:root", "755"),
        ({"user": "mdinfra", "group": "adm", "mode": "0770"}, "mdinfra:adm", "770"),
    ],
)
def test_ensure_directory(
    state: State, host: Host, kwargs: dict[str, str], owner: str, mode: str
) -> None:
    """Create a directory with the default or requested ownership and mode."""
    path = "/opt/example"
    add_deploy(state, files.ensure_directory, path, **kwargs)
    run_ops(state)

    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"mkdir -p {path}" in commands
    assert f"chown {owner} {path}" in commands
    assert f"chmod {mode} {path}" in commands
    assert state.results[host].error_ops == 0


@pytest.mark.parametrize("create_remote_dir", [False, True])
def test_write_executable(
    state: State, host: Host, monkeypatch: pytest.MonkeyPatch, create_remote_dir: bool
) -> None:
    """Install a root executable and create its parent only on request."""
    path = "/opt/example/tool"
    content = "#!/bin/sh\necho example\n"
    uploads: list[tuple[str, str, bool]] = []
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, source: StringIO, destination: str, **kwargs: Any
    ) -> bool:
        uploads.append((destination, source.getvalue(), kwargs["_sudo"]))
        return original(self, source, destination, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    add_deploy(
        state,
        files.write_executable,
        path,
        content,
        name="Install example tool",
        create_remote_dir=create_remote_dir,
    )
    run_ops(state)

    assert uploads == [(path, "#!/bin/sh\n# Managed by mdinfra\necho example\n", True)]
    commands = cast(FakeConnector, host.connector).executed_commands
    assert ("mkdir -p /opt/example" in commands) is create_remote_dir
    assert f"chown root:root {path}" in commands
    assert f"chmod 755 {path}" in commands
    assert state.results[host].error_ops == 0
