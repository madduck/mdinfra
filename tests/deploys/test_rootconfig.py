"""Tests for the root configuration deployment."""

from collections.abc import Mapping
from io import StringIO
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra import host as current_host
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.operations import files

from mdinfra.deploys.rootconfig import ensure


@pytest.mark.parametrize("aliases", [None, {}])
def test_defaults_do_nothing(
    state: State, aliases: Mapping[str, str] | None, caplog: pytest.LogCaptureFixture
) -> None:
    """Omitted home contents and empty aliases do not plan operations."""
    add_deploy(state, ensure, aliases=aliases)
    run_ops(state)

    assert not any("Starting operation:" in message for message in caplog.messages)


@pytest.mark.parametrize("kind", ["missing", "file", "broken-link", "file-link"])
def test_skips_non_directories(state: State, tmp_path: Path, kind: str) -> None:
    """Skip missing paths, regular files, and symlinks that are not directories."""
    homedir = tmp_path / "home"
    if kind == "file":
        homedir.write_text("not a directory\n", encoding="utf-8")
    elif kind in ("broken-link", "file-link"):
        target = tmp_path / "target"
        if kind == "file-link":
            target.write_text("not a directory\n", encoding="utf-8")
        homedir.symlink_to(target)

    with patch.object(files, "sync") as sync:
        add_deploy(state, ensure, homedir=homedir)
        run_ops(state)

    sync.assert_not_called()


@pytest.mark.parametrize("symlink", [False, True])
def test_syncs_directory_without_deleting(
    state: State, host: Host, tmp_path: Path, symlink: bool
) -> None:
    """Sync directory contents to /root and explicitly preserve remote extras."""
    directory = tmp_path / "contents"
    directory.mkdir()
    (directory / ".profile").write_text("export EDITOR=vi\n", encoding="utf-8")
    homedir = directory
    if symlink:
        homedir = tmp_path / "home"
        homedir.symlink_to(directory, target_is_directory=True)

    with patch.object(files, "sync", wraps=files.sync) as sync:
        add_deploy(state, ensure, homedir=homedir)
        run_ops(state)

    sync.assert_called_once()
    assert Path(sync.call_args.kwargs["src"]).resolve() == directory
    assert sync.call_args.kwargs["dest"] == "/root"
    assert sync.call_args.kwargs["delete"] is False
    commands = cast(FakeConnector, host.connector).executed_commands
    assert any("/root/.profile" in command for command in commands)
    assert state.results[host].error_ops == 0


@pytest.mark.parametrize("with_home", [False, True])
def test_installs_executable_aliases_in_one_operation(
    state: State,
    host: Host,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    with_home: bool,
) -> None:
    """Report one alias operation and install every script with sudo."""
    aliases = MappingProxyType(
        {"ll": "ls -la", "show-env": "env LANG=C printf '%s\\n'"}
    )
    uploads: list[tuple[str, str, bool]] = []
    original = FakeConnector.put_file

    def upload(
        connector: FakeConnector, source: StringIO, destination: str, **kwargs: Any
    ) -> bool:
        uploads.append((destination, source.getvalue(), kwargs["_sudo"]))
        return original(connector, source, destination, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    add_deploy(
        state,
        ensure,
        homedir=tmp_path if with_home else tmp_path / "missing",
        aliases=aliases,
    )
    run_ops(state)

    headings = [
        msg.partition("Starting operation: ")[2].strip()
        for msg in caplog.messages
        if "Starting operation: " in msg
    ]
    expected = ["rootconfig | Install root command aliases"]
    if with_home:
        expected.insert(0, "rootconfig | Sync root's home directory contents")
    assert headings == expected

    assert uploads == [
        (
            f"/usr/local/sbin/{key}",
            f'#!/bin/sh\n# Managed by mdinfra\nexec {value} "$@"\n',
            True,
        )
        for key, value in aliases.items()
    ]
    commands = cast(FakeConnector, host.connector).executed_commands
    for key in aliases:
        assert f"chmod 755 /usr/local/sbin/{key}" in commands
        assert f"chown root:root /usr/local/sbin/{key}" in commands
    assert state.results[host].error_ops == 0


def test_hosts_with_different_aliases_share_one_operation(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Report one alias operation even when each host installs different files."""
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (["@fake/one", "@fake/two"], {"fake_delay": 0, "fake_delay_jitter": 0})
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)

    def configure() -> None:
        name = current_host.name.rsplit("/", 1)[-1]
        ensure(aliases={name: "id"})

    add_deploy(state, configure)
    run_ops(state)

    assert sum("Starting operation:" in msg for msg in caplog.messages) == 1
    for name in ("one", "two"):
        host = inventory.get_host(f"@fake/{name}")
        commands = cast(FakeConnector, host.connector).executed_commands
        assert [cmd for cmd in commands if cmd.startswith("chmod 755 ")] == [
            f"chmod 755 /usr/local/sbin/{name}"
        ]
