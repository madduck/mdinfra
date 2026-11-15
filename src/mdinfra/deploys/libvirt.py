"""Install libvirt's network daemons with optional host-firewall integration."""

from __future__ import annotations

from shlex import quote
from typing import TYPE_CHECKING, Any

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, files

from ..util import get_template_loader, get_template_path

if TYPE_CHECKING:
    from ..firewall import Firewall

_HOOK_DIR = "/etc/libvirt/hooks"


@deploy()
def ensure_daemon(libvirt: dict[str, Any], firewall: Firewall | None = None) -> None:
    """Install libvirt and optionally register its guest-bridge access requirements.

    Install the network and nwfilter drivers and select their nftables backend.
    The firewall context owns host-firewall rules, runtime membership hooks, and
    bridge restoration. This deployment does not restart libvirt services.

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
        firewall.allow_libvirt(
            bridge_interfaces=libvirt.get("daemon", {}).get("bridge_interfaces", [])
        )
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
