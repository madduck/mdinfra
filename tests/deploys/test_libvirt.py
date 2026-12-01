"""Tests for the libvirt daemon deployment."""

from __future__ import annotations

import hashlib
import os
import re

# Execute generated configuration commands only against temporary files.
import subprocess  # nosec B404
from pathlib import Path
from shlex import quote
from typing import Any, cast
from unittest.mock import create_autospec

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.exceptions import OperationError
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import libvirt

HOST = "@fake/libvirt"
NETWORK_HOOK = "/etc/libvirt/hooks/network"


def _commands(
    contents: dict[str, str] | None = None,
    backend: str | None = None,
    links: dict[str, str] | None = None,
    libvirt_config: dict[str, Any] | None = None,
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
        responses[re.compile(rf"sha1sum .*{re.escape(path)}")] = f"{checksum}  -"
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
    firewall = create_autospec(Firewall, instance=True)
    firewall.template_context = {
        "table_name": "filter",
        "input_chain_name": "input_new",
    }
    add_deploy(
        state,
        libvirt.ensure_daemon,
        libvirt=libvirt_config or {},
        firewall=firewall,
    )
    firewall.register_fragment.assert_called_once_with(
        "libvirt",
        template="libvirt/integrate-with-libvirt.nft.j2",
        priority=20,
        context={
            "bridge_interfaces": tuple(
                sorted(
                    set(
                        (libvirt_config or {})
                        .get("daemon", {})
                        .get("bridge_interfaces", [])
                    )
                )
            )
        },
    )
    firewall.on_reload.assert_called_once_with(
        "libvirtd.service",
        callback="/usr/local/libexec/mdinfra/libvirt/restore-nftables",
    )
    run_ops(state)
    host = inventory.get_host(HOST)
    assert state.results[host].error_ops == 0
    return cast(FakeConnector, host.connector).executed_commands


def test_installs_packages() -> None:
    """Install the daemon, drivers, client, and DNS hook runtime."""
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
        "python3",
    ):
        assert package in install


@pytest.mark.parametrize("filename", ["network.conf", "nwfilter.conf"])
def test_configures_nftables_backend(filename: str) -> None:
    """Append the backend assignment when it is missing."""
    commands = _commands()
    assert any(
        f"/etc/libvirt/{filename}" in command
        and 'firewall_backend = "nftables" # Managed by mdinfra' in command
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
        '# Keep this comment\nfirewall_backend = "nftables" # Managed by mdinfra\n'
        "other_option = 1\n"
    )


@pytest.mark.parametrize(
    ("path", "mode"),
    [
        ("/etc/libvirt/hooks/libvirt-hook.sh", "755"),
        ("/etc/libvirt/hooks/network.d/forward-dns.py", "755"),
        ("/etc/tmpfiles.d/mdinfra-libvirt-dns.conf", "644"),
        ("/etc/dnsmasq.d/mdinfra-libvirt.conf", "644"),
        ("/etc/default/libvirt-guests.local", "644"),
    ],
)
def test_installs_templates(path: str, mode: str) -> None:
    """Install executable hooks and read-only configuration files."""
    commands = _commands()
    assert f"chmod {mode} {path}" in commands
    assert all("/etc/mdinfra" not in cmd for cmd in commands)


def test_creates_dns_servers_list_only_when_missing() -> None:
    """Create the marked runtime list before configuring dnsmasq."""
    create = "systemd-tmpfiles --create /etc/tmpfiles.d/mdinfra-libvirt-dns.conf"
    commands = _commands()
    configure = next(
        command for command in commands if "try-restart dnsmasq" in command
    )
    assert commands.index(create) < commands.index(configure)
    assert create not in _commands({"/run/mdinfra/libvirt/servers": "# Live rules\n"})
    assert "mkdir -p /run/mdinfra/libvirt" in commands
    assert not any(cmd.endswith(" /run/mdinfra") for cmd in commands)


def test_restarts_dnsmasq_only_when_installing_the_servers_file_setting() -> None:
    """Check the host configuration before restarting a running DNS service."""
    path = "/etc/dnsmasq.d/mdinfra-libvirt.conf"
    contents = (
        "# Managed by mdinfra\n"
        "# Libvirt zone rules. dnsmasq reads this list again on SIGHUP.\n"
        "servers-file=/run/mdinfra/libvirt/servers\n"
    )
    restart = "systemctl try-restart dnsmasq.service"
    assert any(restart in command for command in _commands())
    assert not any(restart in command for command in _commands({path: contents}))


@pytest.mark.parametrize("service_status,check_status", [(3, 0), (0, 1), (0, 0)])
def test_checks_dnsmasq_configuration_without_an_init_script(
    tmp_path: Path, service_status: int, check_status: int
) -> None:
    """Check the main configuration and drop-ins before restarting dnsmasq."""
    log = tmp_path / "calls"
    stubs = {
        "systemctl": f'if [ "$1" = is-active ]; then exit {service_status}; fi\n',
        "dnsmasq": f"exit {check_status}\n",
    }
    for name, body in stubs.items():
        stub = tmp_path / name
        stub.write_text(
            f"#!/bin/sh\nprintf '%s %s\\n' {name} \"$*\" >> {quote(str(log))}\n{body}",
            encoding="utf-8",
        )
        stub.chmod(0o755)
    command = next(
        command for command in _commands() if "systemctl try-restart dnsmasq" in command
    )
    assert "/etc/init.d/" not in command
    # The generated command can find only the temporary service and DNS tools.
    result = subprocess.run(  # nosec B603
        ["/bin/sh", "-c", command],
        env={**os.environ, "PATH": str(tmp_path)},
        check=False,
    )
    expected = ["systemctl is-active --quiet dnsmasq.service"]
    if service_status == 0:
        expected.append(
            "dnsmasq --test --conf-dir=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new"
        )
        if check_status == 0:
            expected.append("systemctl try-restart dnsmasq.service")
    assert result.returncode == check_status
    assert log.read_text(encoding="utf-8").splitlines() == expected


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
    edit = re.sub(rf"{re.escape(remote_path)}(?=\s|$)", quote(str(path)), edit)
    subprocess.run(  # nosec B603, B607
        ["sh", "-c", edit],
        check=True,
    )
    updated = path.read_text(encoding="utf-8")
    assert updated == (
        "# BEGIN PYINFRA BLOCK\n"
        "# Managed by mdinfra\n"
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


@pytest.mark.parametrize("bridges", [[], ["virbr0", "virbr1"]])
def test_registers_explicit_bridge_requirements(bridges: list[str]) -> None:
    """Ignore inventory configuration and defer firewall application."""
    commands = _commands(
        libvirt_config={"daemon": {"bridge_interfaces": bridges}},
        data={"libvirt": {"daemon": {"bridge_interfaces": ["unused0"]}}},
    )
    assert not any("systemctl restart" in command for command in commands)
    assert not any("/usr/sbin/nft -f" in command for command in commands)
    assert any("restore-nftables" in command for command in commands)
