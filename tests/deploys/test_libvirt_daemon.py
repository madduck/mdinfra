"""Tests for the libvirt daemon deployment."""

from __future__ import annotations

import hashlib
import re

# Execute generated configuration commands only against temporary files.
import subprocess  # nosec B404
from pathlib import Path
from shlex import quote
from typing import Any, cast

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.deploys import libvirt_daemon

HOST = "@fake/libvirt"
DROP_IN = "/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf"


def _commands(contents: str | None = None, backend: str | None = None) -> list[str]:
    """Run the deployment and return the commands sent to the fake host."""
    responses: dict[Any, Any] = {
        "dpkg --version": "dpkg",
        "dpkg -l": "",
        "systemctl": "inactive",
    }
    if contents is not None:
        responses[re.compile(rf"stat .*{re.escape(DROP_IN)}")] = (
            f"user=root group=root mode=-rw-r--r-- "
            f"atime=0 mtime=0 ctime=0 size={len(contents)} '{DROP_IN}'"
        )
        checksum = hashlib.sha1(contents.encode(), usedforsecurity=False).hexdigest()
        responses["sha1sum"] = f"{checksum}  {DROP_IN}"
    if backend is not None:
        responses[re.compile(r"grep .*blank")] = backend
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
    add_deploy(state, libvirt_daemon.ensure)
    run_ops(state)
    host = inventory.get_host(HOST)
    assert state.results[host].error_ops == 0
    return cast(FakeConnector, host.connector).executed_commands


def test_installs_packages() -> None:
    """Install all three requested packages."""
    commands = _commands()
    install = next(
        command
        for command in commands
        if "apt-get" in command and " install " in command
    )
    for package in (
        "libvirt-daemon",
        "libvirt-daemon-driver-network",
        "libvirt-daemon-driver-nwfilter",
    ):
        assert package in install


@pytest.mark.parametrize("filename", ["network.conf", "nwfilter.conf"])
def test_configures_nftables_backend(filename: str) -> None:
    """Append the backend assignment when it is missing."""
    commands = _commands()
    assert any(
        f"/etc/libvirt/{filename}" in command
        and 'firewall_backend = "nftables"' in command
        for command in commands
    )


@pytest.mark.parametrize("filename", ["network.conf", "nwfilter.conf"])
@pytest.mark.parametrize(
    "backend",
    [
        'firewall_backend = "iptables"',
        '  #firewall_backend = "iptables"',
        '\t#\tfirewall_backend\t= "iptables"',
    ],
)
def test_replaces_existing_backend(tmp_path: Path, filename: str, backend: str) -> None:
    """Run the generated edit and preserve unrelated configuration."""
    remote_path = f"/etc/libvirt/{filename}"
    path = tmp_path / filename
    path.write_text(
        f"# Keep this comment\n{backend}\nother_option = 1\n", encoding="utf-8"
    )
    commands = _commands(backend=backend)
    edit = next(
        command
        for command in commands
        if command.startswith("sed ") and remote_path in command
    )
    # Only the temporary path is accessible to this trusted generated command.
    subprocess.run(  # nosec B603, B607
        ["sh", "-c", edit.replace(remote_path, quote(str(path)))],
        check=True,
    )
    assert path.read_text(encoding="utf-8") == (
        '# Keep this comment\nfirewall_backend = "nftables"\nother_option = 1\n'
    )


@pytest.mark.parametrize(
    ("path", "mode"),
    [
        ("/etc/libvirt/hooks/network", "755"),
        ("/etc/libvirt/hooks/network.d/integration-with-nft", "755"),
        ("/etc/nftables/include.d/20-libvirt.nft", "440"),
        (DROP_IN, "644"),
    ],
)
def test_installs_templates(path: str, mode: str) -> None:
    """Install executable hooks and read-only configuration files."""
    assert any(f"chmod {mode} {path}" in command for command in _commands())


def test_reloads_systemd_for_new_drop_in() -> None:
    """Load the new ordering rule without restarting services."""
    commands = _commands()
    assert any("systemctl daemon-reload" in command for command in commands)
    assert not any("systemctl restart" in command for command in commands)


def test_matching_drop_in_does_not_reload_systemd() -> None:
    """An unchanged ordering rule does not trigger another daemon reload."""
    commands = _commands("[Unit]\nBefore=libvirtd.service\n")
    assert not any("systemctl daemon-reload" in command for command in commands)
