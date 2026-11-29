"""Tests for the root configuration deployment."""

from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import cast
from unittest.mock import patch

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.operations import files

from mdinfra.deploys.rootconfig import ensure


@pytest.mark.parametrize("aliases", [None, {}])
def test_defaults_do_nothing(
    state: State, host: Host, aliases: Mapping[str, str] | None
) -> None:
    """Omitted home contents and empty aliases do not plan operations."""
    with patch.object(files, "sync") as sync, patch.object(files, "put") as put:
        add_deploy(state, ensure, aliases=aliases)
        run_ops(state)

    sync.assert_not_called()
    put.assert_not_called()
    assert state.results[host].error_ops == 0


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
def test_installs_executable_aliases(
    state: State, host: Host, tmp_path: Path, with_home: bool
) -> None:
    """Install each mapping entry verbatim as an executable root-owned script."""
    aliases = MappingProxyType(
        {"ll": "ls -la", "show-env": "env LANG=C printf '%s\\n'"}
    )
    with patch.object(files, "put", wraps=files.put) as put:
        add_deploy(
            state,
            ensure,
            homedir=tmp_path if with_home else tmp_path / "missing",
            aliases=aliases,
        )
        run_ops(state)

    assert put.call_count == len(aliases)
    for call, (key, value) in zip(put.call_args_list, aliases.items(), strict=True):
        assert call.kwargs["dest"] == f"/usr/local/sbin/{key}"
        assert call.kwargs["src"].getvalue() == (
            f'#!/bin/sh\n# Managed by mdinfra\nexec {value} "$@"\n'
        )
        assert call.kwargs["mode"] == "0755"
        assert call.kwargs["user"] == "root"
        assert call.kwargs["group"] == "root"
    commands = cast(FakeConnector, host.connector).executed_commands
    for key in aliases:
        assert any(f"chmod 755 /usr/local/sbin/{key}" in cmd for cmd in commands)
    assert state.results[host].error_ops == 0
