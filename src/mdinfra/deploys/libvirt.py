"""Install libvirt's network daemons with optional host-firewall integration."""

from __future__ import annotations

from shlex import quote
from typing import TYPE_CHECKING, Any

from pyinfra.api.deploy import deploy
from pyinfra.api.operation import OperationMeta
from pyinfra.operations import apt, files, systemd
from pyinfra.operations.util import any_changed

from ..nftables import ManagedFile
from ..util import get_template_loader, get_template_path
from .nftables import _write

if TYPE_CHECKING:
    from ..firewall import Firewall

_HOOK_DIR = "/etc/libvirt/hooks"


@deploy()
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

    Source ``libvirt.libvirt-guests.defaults`` at the top of the main defaults
    file without replacing other configuration. Later assignments take precedence.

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
        name="Install libvirt daemon and network drivers",
        packages=[
            "libvirt-daemon",
            "libvirt-daemon-driver-network",
            "libvirt-daemon-driver-nwfilter",
            "libvirt-clients",
        ],
        _sudo=True,
    )
    for path in ("/etc/libvirt/network.conf", "/etc/libvirt/nwfilter.conf"):
        files.line(
            name=f"Configure the nftables backend in {path}",
            path=path,
            line=r"^[[:blank:]]*#?[[:blank:]]*firewall_backend[[:blank:]]*=.*$",
            replace='firewall_backend = "nftables"',
            extended_regex=True,
            ensure_newline=True,
            _sudo=True,
        )
    for path in (_HOOK_DIR, f"{_HOOK_DIR}/network.d"):
        files.directory(
            name=f"Ensure {path} exists",
            path=path,
            user="root",
            group="root",
            mode="0755",
            _sudo=True,
        )
    context = {
        "hook_dir": quote(_HOOK_DIR),
        "libvirt_guests_defaults": libvirt.get("libvirt-guests", {}).get(
            "defaults", {}
        ),
        "shell_quote": quote,
    }
    for template, path, mode in (
        ("libvirt-hook.sh.j2", f"{_HOOK_DIR}/libvirt-hook.sh", "0755"),
        ("libvirt-guests.local.j2", "/etc/default/libvirt-guests.local", "0644"),
    ):
        files.template(
            name=f"Write {path}",
            src=get_template_path(f"libvirt/{template}"),
            dest=path,
            user="root",
            group="root",
            mode=mode,
            create_remote_dir=False,
            jinja_env_kwargs={"loader": get_template_loader()},
            **context,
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
        content=". /etc/default/libvirt-guests.local",
        before=True,
        after=True,
        _sudo=True,
    )
    if firewall is not None:
        for path in ("/etc/systemd/system/nftables.service.d", "/usr/local/sbin"):
            files.directory(
                name=f"Ensure {path} exists",
                path=path,
                user="root",
                group="root",
                mode="0755",
                _sudo=True,
            )
        integration_context = {
            **firewall.template_context,
            "enforce_entire_ruleset": firewall.enforce_entire_ruleset,
            "shell_quote": quote,
            "nft_hook": quote(f"{_HOOK_DIR}/network.d/integration-with-nft"),
        }
        units: list[OperationMeta] = []
        for template, path, mode in (
            (
                "integration-with-nft.sh.j2",
                f"{_HOOK_DIR}/network.d/integration-with-nft",
                "0755",
            ),
            ("restore-nftables.sh.j2", "/usr/local/sbin/restore-nftables", "0755"),
            (
                "libvirt-nftables-restore.service.j2",
                "/etc/systemd/system/libvirt-nftables-restore.service",
                "0644",
            ),
            (
                "run-before-libvirtd.conf.j2",
                "/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf",
                "0644",
            ),
        ):
            result = _write(
                ManagedFile(
                    path,
                    f"libvirt/{template}",
                    integration_context,
                    mode=mode,
                    group="root",
                )
            )
            if path.endswith((".service", ".conf")):
                units.append(result)
        systemd.daemon_reload(
            name="Load the libvirt firewall integration units",
            _if=any_changed(*units),
            _sudo=True,
        )


def _restore_bridges() -> None:
    """Schedule libvirt firewall recovery after successful policy application."""
    systemd.service(
        name="Restore the libvirt firewall integration after policy application",
        service="libvirt-nftables-restore.service",
        running=True,
        restarted=True,
        _sudo=True,
    )
