"""Install libvirt's network daemons with host DNS and firewall integration."""

from __future__ import annotations

from shlex import quote
from typing import TYPE_CHECKING, Any

from pyinfra.api.deploy import deploy
from pyinfra.api.operation import OperationMeta
from pyinfra.context import host
from pyinfra.facts.files import File
from pyinfra.operations import apt, files, server, systemd

from ..constants import CONFIG_PATH, LIBEXEC_PATH, RUNTIME_PATH
from ..operations.files import ensure_directory, with_managed_header, write_template
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile

if TYPE_CHECKING:
    from collections.abc import Callable

    from ..contexts.firewall import Firewall

_CONFIG = CONFIG_PATH / "libvirt"
_GUEST_DEFAULTS = str(_CONFIG / "libvirt-guests.local")
_HOOK_DIR = "/etc/libvirt/hooks"
_DNSMASQ_DIR = "/etc/dnsmasq.d"
_LIBEXEC = LIBEXEC_PATH / "libvirt"
_RESTORE_TOOL = _LIBEXEC / "restore-nftables"
_DNSMASQ_RUNTIME = RUNTIME_PATH / "libvirt"
_DNSMASQ_SERVERS = str(_DNSMASQ_RUNTIME / "servers")
_TMPFILES = "/etc/tmpfiles.d/mdinfra-libvirt-dns.conf"


@deploy("libvirt-daemon")
def ensure_daemon(libvirt: dict[str, Any], firewall: Firewall | None = None) -> None:
    """Install libvirt and optionally register its guest-bridge access requirements.

    Install the network and nwfilter drivers and select their nftables backend.
    This deployment owns host-firewall rules, runtime membership hooks, and
    bridge restoration. The firewall context applies the rules and schedules
    restoration after successful application. When the firewall enforces the
    entire ruleset, the restoration service restarts ``libvirtd.service`` before
    restoring bridge membership. A daemon reload preserves libvirt's cached
    global-chain state and cannot rebuild deleted tables. Recovery also runs
    after nftables starts, restarts, or reloads. Guest networks are not restarted.

    Link ``/etc/libvirt/hooks/network`` to the generic dispatcher. Fail rather
    than replace an existing non-link. The dispatcher runs network hook helpers.
    Install a native libvirt hook that updates the host dnsmasq on network start
    and stop. Use the network's bridge address for libvirt DNS, or find a DNS
    server via DHCP when Nmap is available. Store rules for this boot in
    ``/run/mdinfra/libvirt``.

    Source ``/etc/mdinfra/libvirt/libvirt-guests.local`` at the top of the main
    defaults file. Later assignments take precedence.

    Args:
        libvirt: Explicit configuration with ``daemon`` and ``libvirt-guests``
            sections. ``daemon.bridge_interfaces`` supplies the initial bridges.
        firewall: Open firewall context that collects the host's requirements.
            If omitted or None, skip firewall registration.
    """
    if firewall is not None:
        firewall.register_fragment(
            "libvirt",
            template="libvirt/integrate-with-libvirt.nft.j2",
            priority=20,
            context={
                "bridge_interfaces": tuple(
                    sorted(set(libvirt.get("daemon", {}).get("bridge_interfaces", [])))
                )
            },
        )
        firewall.after_apply("libvirt/restore", _restore_bridges)
    apt.packages(
        name="Install libvirt daemon, network drivers and hook runtime",
        packages=[
            "libvirt-daemon",
            "libvirt-daemon-driver-network",
            "libvirt-daemon-driver-nwfilter",
            "libvirt-clients",
            "python3",
        ],
        _sudo=True,
    )
    managed_header = with_managed_header("")
    for path in ("/etc/libvirt/network.conf", "/etc/libvirt/nwfilter.conf"):
        files.line(
            name=f"Configure the nftables backend in {path}",
            path=path,
            line=r"^[[:blank:]]*#?[[:blank:]]*firewall_backend[[:blank:]]*=.*$",
            replace=f'firewall_backend = "nftables" {managed_header.rstrip()}',
            extended_regex=True,
            ensure_newline=True,
            _sudo=True,
        )
    for path in (
        _HOOK_DIR,
        f"{_HOOK_DIR}/network.d",
        "/etc/tmpfiles.d",
        _DNSMASQ_DIR,
        str(CONFIG_PATH),
        str(_CONFIG),
        str(RUNTIME_PATH),
        str(_DNSMASQ_RUNTIME),
    ):
        ensure_directory(path)
    context = {
        "dnsmasq_dir": str(_DNSMASQ_RUNTIME),
        "dnsmasq_servers": _DNSMASQ_SERVERS,
        "managed_header": managed_header,
        "hook_dir": quote(_HOOK_DIR),
        "libvirt_guests_defaults": libvirt.get("libvirt-guests", {}).get(
            "defaults", {}
        ),
        "shell_quote": quote,
    }
    for template, path, mode, insert_after_line in (
        ("libvirt-hook.sh.j2", f"{_HOOK_DIR}/libvirt-hook.sh", "0755", 1),
        # The extension lets libvirt run this hook without run-parts repeating it.
        ("forward-dns.py.j2", f"{_HOOK_DIR}/network.d/forward-dns.py", "0755", 1),
        ("dnsmasq-runtime.conf.j2", _TMPFILES, "0644", 0),
        ("libvirt-guests.local.j2", _GUEST_DEFAULTS, "0644", 0),
    ):
        write_template(
            ManagedFile(
                path,
                f"libvirt/{template}",
                context,
                mode,
                "root",
                "root",
                insert_after_line=insert_after_line,
            ),
            sudo=True,
        )
    if host.get_fact(File, path=_DNSMASQ_SERVERS, _sudo=True) is None:
        server.shell(
            name="Create the libvirt DNS forwarding list",
            commands=f"systemd-tmpfiles --create {_TMPFILES}",
            _sudo=True,
        )
    dnsmasq_config = write_template(
        ManagedFile(
            f"{_DNSMASQ_DIR}/mdinfra-libvirt.conf",
            "libvirt/dnsmasq.conf.j2",
            context,
            "0644",
            "root",
            "root",
        ),
        sudo=True,
    )
    server.shell(
        name="Activate the libvirt forwarding list in an active dnsmasq service",
        commands=(
            "if systemctl is-active --quiet dnsmasq.service; then "
            f"dnsmasq --test --conf-dir={_DNSMASQ_DIR},.dpkg-dist,.dpkg-old,.dpkg-new "
            "&& systemctl try-restart dnsmasq.service; fi"
        ),
        _if=dnsmasq_config.did_change,
        _sudo=True,
    )
    files.link(
        name="Install libvirt hook for networks",
        path=f"{_HOOK_DIR}/network",
        target="libvirt-hook.sh",
        _sudo=True,
    )
    files.block(
        name="Source local libvirt guest defaults before the main configuration",
        path="/etc/default/libvirt-guests",
        content=with_managed_header(f". {_GUEST_DEFAULTS}"),
        before=True,
        after=True,
        _sudo=True,
    )
    if firewall is not None:
        _install_firewall_integration(firewall)


def _install_firewall_integration(firewall: Firewall) -> None:
    for path in ("/etc/systemd/system/nftables.service.d", str(_LIBEXEC)):
        ensure_directory(path)
    context = {
        **firewall.template_context,
        "enforce_entire_ruleset": firewall.enforce_entire_ruleset,
        "shell_quote": quote,
        "nft_hook": quote(f"{_HOOK_DIR}/network.d/integration-with-nft"),
        "restore_tool": _RESTORE_TOOL,
    }
    units: list[OperationMeta] = []
    for template, path, mode, insert_after_line in (
        (
            "integration-with-nft.sh.j2",
            f"{_HOOK_DIR}/network.d/integration-with-nft",
            "0755",
            1,
        ),
        ("restore-nftables.sh.j2", str(_RESTORE_TOOL), "0755", 1),
        (
            "libvirt-nftables-restore.service.j2",
            "/etc/systemd/system/libvirt-nftables-restore.service",
            "0644",
            0,
        ),
        (
            "run-before-libvirtd.conf.j2",
            "/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf",
            "0644",
            0,
        ),
    ):
        result = write_template(
            ManagedFile(
                path,
                f"libvirt/{template}",
                context,
                mode,
                "root",
                "root",
                insert_after_line=insert_after_line,
            ),
            sudo=True,
            trim=True,
        )
        if path.endswith((".service", ".conf")):
            units.append(result)
    reload_if_changed(*units, name="Load the libvirt firewall integration units")


def _restore_bridges(policy_loaded: Callable[[], bool]) -> None:
    """Schedule libvirt firewall recovery after successful policy application."""
    systemd.service(
        name="Restore the libvirt firewall integration after policy application",
        service="libvirt-nftables-restore.service",
        running=True,
        restarted=True,
        _if=policy_loaded,
        _sudo=True,
    )
