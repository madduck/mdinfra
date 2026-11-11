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
from pyinfra.api.exceptions import OperationError
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.deploys import libvirt
from tests import template_env

HOST = "@fake/libvirt"
DROP_IN = "/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf"
RESTORE_UNIT = "/etc/systemd/system/libvirt-nftables-restore.service"
NETWORK_HOOK = "/etc/libvirt/hooks/network"


def _commands(
    contents: dict[str, str] | None = None,
    backend: str | None = None,
    links: dict[str, str] | None = None,
    libvirt_config: dict[str, Any] | None = None,
    table_name: str = "filter",
    input_chain_name: str = "input_new",
    data: dict[str, Any] | None = None,
) -> list[str]:
    """Run the deployment and return the commands sent to the fake host."""
    responses: dict[Any, Any] = {
        "dpkg --version": "dpkg",
        "dpkg -l": "",
        "systemctl": "inactive",
    }
    for path, content in (contents or {}).items():
        block = re.search(
            r"# BEGIN PYINFRA BLOCK\n(.*?)# END PYINFRA BLOCK", content, re.DOTALL
        )
        responses[re.compile(rf"^awk .* {re.escape(path)} \|\|")] = (
            block.group(1) if block else ""
        )
        responses[re.compile(rf"stat .*{re.escape(path)} ")] = (
            f"user=root group=root mode=-rw-r--r-- "
            f"atime=0 mtime=0 ctime=0 size={len(content)} '{path}'"
        )
        checksum = hashlib.sha1(content.encode(), usedforsecurity=False).hexdigest()
        responses[re.compile(rf"sha1sum .*{re.escape(path)}")] = f"{checksum}  {path}"
    for path, target in (links or {}).items():
        responses[re.compile(rf"stat .*{re.escape(path)} ")] = (
            f"user=root group=root mode=lrwxrwxrwx "
            f"atime=0 mtime=0 ctime=0 size={len(target)} '{path}' -> '{target}'"
        )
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
                        "nftables": {"unexpected_host_data": True},
                        "libvirt_daemon": {"bridge_interfaces": ["wrong0"]},
                        "libvirt": {
                            "libvirt-guests": {"defaults": {"ON_BOOT": "wrong"}}
                        },
                        **(data or {}),
                    },
                )
            ],
            {},
        )
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    add_deploy(
        state,
        libvirt.ensure_daemon,
        libvirt=libvirt_config or {},
        table_name=table_name,
        input_chain_name=input_chain_name,
    )
    run_ops(state)
    host = inventory.get_host(HOST)
    assert state.results[host].error_ops == 0
    return cast(FakeConnector, host.connector).executed_commands


def test_installs_packages() -> None:
    """Install the daemon, drivers, and client for network queries."""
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
        "libvirt-clients",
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
        ("/etc/libvirt/hooks/libvirt-hook.sh", "755"),
        ("/etc/libvirt/hooks/network.d/integration-with-nft", "755"),
        ("/etc/nftables/include.d/20-libvirt.nft", "660"),
        (DROP_IN, "644"),
        ("/usr/local/sbin/restore-nftables", "755"),
        (RESTORE_UNIT, "644"),
        ("/etc/default/libvirt-guests.local", "644"),
    ],
)
def test_installs_templates(path: str, mode: str) -> None:
    """Install executable hooks and read-only configuration files."""
    assert f"chmod {mode} {path}" in _commands()


@pytest.mark.parametrize("target", [None, "old-hook.sh", "libvirt-hook.sh"])
def test_installs_network_hook_link(tmp_path: Path, target: str | None) -> None:
    """Create or replace the link, and leave the correct link unchanged."""
    path = tmp_path / "network"
    if target is not None:
        path.symlink_to(target)
    commands = _commands(links={NETWORK_HOOK: target} if target else {})
    edits = [
        command
        for command in commands
        if NETWORK_HOOK in command.split() and command.startswith(("ln ", "rm "))
    ]
    assert bool(edits) == (target != "libvirt-hook.sh")
    for command in edits:
        subprocess.run(  # nosec B603, B607
            ["sh", "-c", command.replace(NETWORK_HOOK, quote(str(path)))],
            check=True,
        )
    assert path.is_symlink()
    assert path.readlink() == Path("libvirt-hook.sh")


def test_rejects_existing_network_hook_file() -> None:
    """Fail before execution rather than replace an existing regular hook file."""
    with pytest.raises(
        OperationError, match=rf"^{re.escape(NETWORK_HOOK)} exists and is not a link$"
    ):
        _commands({NETWORK_HOOK: "#!/bin/sh\n# Existing custom hook\n"})


@pytest.mark.parametrize("original", ["", "# Keep this comment\nON_BOOT=start\n"])
def test_sources_guest_defaults_at_top(tmp_path: Path, original: str) -> None:
    """Prepend the local defaults source and preserve existing configuration."""
    remote_path = "/etc/default/libvirt-guests"
    path = tmp_path / "libvirt-guests"
    path.write_text(original, encoding="utf-8")
    commands = _commands({remote_path: original})
    edit = next(
        command
        for command in commands
        if command.startswith('OUT="') and remote_path in command
    )
    # Redirect the edit target but keep the sourced .local path unchanged.
    edit = re.sub(rf"{re.escape(remote_path)}(?!\.local)", quote(str(path)), edit)
    subprocess.run(  # nosec B603, B607
        ["sh", "-c", edit],
        check=True,
    )
    updated = path.read_text(encoding="utf-8")
    assert updated == (
        "# BEGIN PYINFRA BLOCK\n"
        ". /etc/default/libvirt-guests.local\n"
        "# END PYINFRA BLOCK\n"
        f"{original}"
    )
    commands = _commands({remote_path: updated})
    assert not any(
        command.startswith('OUT="') and remote_path in command for command in commands
    )


def test_renders_guest_defaults_from_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Upload the local file rendered from the supplied libvirt configuration."""
    # The fake connector discards uploads, so capture the rendered file.
    original = FakeConnector.put_file
    rendered: list[str] = []

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        if remote_filename == "/etc/default/libvirt-guests.local":
            rendered.append(filename.getvalue())
        return original(self, filename, remote_filename, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    _commands(libvirt_config={"libvirt-guests": {"defaults": {"ON_BOOT": "ignore"}}})
    assert "ON_BOOT=ignore\n" in rendered[0]


@pytest.mark.parametrize(
    ("libvirt_config", "table_name", "input_chain_name", "bridges"),
    [
        ({}, "filter", "input_new", []),
        (
            {"daemon": {"bridge_interfaces": ["virbr0", "virbr1"]}},
            "firewall",
            "incoming",
            ["virbr0", "virbr1"],
        ),
    ],
)
def test_renders_explicit_firewall_config(
    monkeypatch: pytest.MonkeyPatch,
    libvirt_config: dict[str, Any],
    table_name: str,
    input_chain_name: str,
    bridges: list[str],
) -> None:
    """Use explicit arguments and ignore unrelated or obsolete host data."""
    original = FakeConnector.put_file
    rendered: dict[str, str] = {}

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        rendered[remote_filename] = filename.getvalue()
        return original(self, filename, remote_filename, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    _commands(
        libvirt_config=libvirt_config,
        table_name=table_name,
        input_chain_name=input_chain_name,
        data={
            "nftables": {"table_name": "unused", "openports": ["invalid"]},
            "libvirt_daemon": {"bridge_interfaces": ["obsolete0"]},
            "libvirt": {
                "daemon": {"bridge_interfaces": ["unused0"]},
                "libvirt-guests": {"defaults": {"ON_BOOT": "unused"}},
            },
        },
    )
    rules = rendered["/etc/nftables/include.d/20-libvirt.nft"]
    assert f"table inet {table_name} {{" in rules
    assert f"chain {input_chain_name} {{" in rules
    assert ("elements" in rules) == bool(bridges)
    for bridge in bridges:
        assert f'"{bridge}"' in rules
    assert "obsolete0" not in rules
    assert "unused0" not in rules
    assert (
        f"TABLE={quote(table_name)}\n"
        in rendered["/etc/libvirt/hooks/network.d/integration-with-nft"]
    )
    assert "ON_BOOT" not in rendered["/etc/default/libvirt-guests.local"]


def test_creates_local_sbin() -> None:
    """Create the root-owned destination directory for the restoration helper."""
    commands = _commands()
    assert "mkdir -p /usr/local/sbin" in commands
    assert "chmod 755 /usr/local/sbin" in commands
    assert "chown root:root /usr/local/sbin" in commands


def test_reloads_systemd_for_new_drop_in() -> None:
    """Load the new ordering rule without restarting services."""
    commands = _commands()
    assert any("systemctl daemon-reload" in command for command in commands)
    assert not any("systemctl restart" in command for command in commands)


@pytest.mark.parametrize("changed_path", [None, DROP_IN, RESTORE_UNIT])
def test_reloads_systemd_only_for_changed_units(changed_path: str | None) -> None:
    """Reload systemd if either unit file changes, but not if both match."""
    contents = {
        DROP_IN: template_env.get_template(
            "libvirt/run-before-libvirtd.conf.j2"
        ).render(),
        RESTORE_UNIT: template_env.get_template(
            "libvirt/libvirt-nftables-restore.service.j2"
        ).render(),
    }
    if changed_path is not None:
        contents[changed_path] = "# Old configuration\n"
    commands = _commands(contents)
    reloads = [command for command in commands if "systemctl daemon-reload" in command]
    assert len(reloads) == (0 if changed_path is None else 1)
    assert not any("systemctl restart" in command for command in commands)
    assert not any("systemctl start" in command for command in commands)
