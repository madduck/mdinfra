"""Install libvirt's network daemons and their nftables integration.

The hooks maintain a set of libvirt bridge interfaces in the host firewall.
A systemd service restores the set after nftables starts or restarts.
The firewall delegates forwarding on those interfaces to libvirt's own rules.
Services are not restarted, so the deployment does not interrupt running guests.
"""

from __future__ import annotations

from shlex import quote
from typing import Any

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, files, systemd
from pyinfra.operations.util import any_changed

from ..nftables import INCLUDE_DIR, NftablesConfig
from ..util import get_template_loader, get_template_path

_HOOK_DIR = "/etc/libvirt/hooks"
_DROP_IN_DIR = "/etc/systemd/system/nftables.service.d"
_DROP_IN = f"{_DROP_IN_DIR}/run-before-libvirtd.conf"
_RESTORE_UNIT = "/etc/systemd/system/libvirt-nftables-restore.service"


@deploy()
def ensure(
    nftables: dict[str, Any] | None = None,
    libvirt_daemon: dict[str, Any] | None = None,
    libvirt: dict[str, Any] | None = None,
) -> None:
    """Install the libvirt daemon with the nftables firewall backend.

    Install the network and nwfilter drivers, configure both backends, and
    install the hooks, firewall include, and systemd units. Restore active
    bridges after nftables starts or restarts, without replaying other hooks.
    Reload systemd when either unit file changes. Do not restart services.

    Link ``/etc/libvirt/hooks/network`` to ``libvirt-hook.sh``. Replace an
    existing link if needed. Fail without replacing an existing non-link.

    The ``libvirt_daemon`` argument supplies the initial bridge interfaces.
    Hooks add and remove interfaces when libvirt starts and stops networks.
    The table name comes from ``nftables.table_name``.

    Render ``libvirt.libvirt-guests.defaults`` as shell variable assignments in
    ``/etc/default/libvirt-guests.local``. Source it at the top of
    ``/etc/default/libvirt-guests``, preserving the rest of that file.
    Values are literal text. Later assignments in the main file take precedence.
    Host data are not read.

    Args:
        nftables: The firewall settings passed to the nftables deployment.
            Omitted or empty settings use the built-in defaults.
        libvirt_daemon: Daemon settings. The ``bridge_interfaces`` key holds
            the initial bridge interfaces and defaults to an empty list.
        libvirt: Libvirt settings. The ``libvirt-guests.defaults`` mapping
            holds shell variable names and values. It defaults to empty.
    """
    config = NftablesConfig.from_host_data(nftables or {})
    libvirt_data = libvirt_daemon or {}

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

    for path, group, mode in (
        (_HOOK_DIR, "root", "0755"),
        (f"{_HOOK_DIR}/network.d", "root", "0755"),
        (INCLUDE_DIR, "adm", "0770"),
        (_DROP_IN_DIR, "root", "0755"),
        ("/usr/local/sbin", "root", "0755"),
    ):
        files.directory(
            name=f"Ensure {path} exists",
            path=path,
            user="root",
            group=group,
            mode=mode,
            _sudo=True,
        )

    context = {
        "hook_dir": quote(_HOOK_DIR),
        "nft_hook": quote(f"{_HOOK_DIR}/network.d/integration-with-nft"),
        "table_name": config.table_name,
        "shell_table_name": quote(config.table_name),
        "bridge_interfaces": libvirt_data.get("bridge_interfaces", []),
        "libvirt_guests_defaults": (libvirt or {})
        .get("libvirt-guests", {})
        .get("defaults", {}),
        "shell_quote": quote,
    }
    loader = get_template_loader()
    systemd_units = []
    for template, path, group, mode in (
        ("libvirt-hook.sh.j2", f"{_HOOK_DIR}/libvirt-hook.sh", "root", "0755"),
        (
            "integration-with-nft.sh.j2",
            f"{_HOOK_DIR}/network.d/integration-with-nft",
            "root",
            "0755",
        ),
        (
            "integrate-with-libvirt.nft.j2",
            f"{INCLUDE_DIR}/20-libvirt.nft",
            "adm",
            "0660",
        ),
        (
            "restore-nftables.sh.j2",
            "/usr/local/sbin/restore-nftables",
            "root",
            "0755",
        ),
        ("libvirt-nftables-restore.service.j2", _RESTORE_UNIT, "root", "0644"),
        ("run-before-libvirtd.conf.j2", _DROP_IN, "root", "0644"),
        (
            "libvirt-guests.local.j2",
            "/etc/default/libvirt-guests.local",
            "root",
            "0644",
        ),
    ):
        # pyinfra does not use the Jinja loader to resolve src.
        # TODO: remove once https://github.com/pyinfra-dev/pyinfra/issues/2055 is fixed
        installed = files.template(
            name=f"Write {path}",
            src=get_template_path(f"libvirt/{template}"),
            dest=path,
            user="root",
            group=group,
            mode=mode,
            create_remote_dir=False,
            jinja_env_kwargs={"loader": loader},
            **context,
            _sudo=True,
        )
        if path in (_DROP_IN, _RESTORE_UNIT):
            systemd_units.append(installed)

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

    systemd.daemon_reload(
        name="Load the libvirt firewall ordering and restoration units",
        _if=any_changed(*systemd_units),
        _sudo=True,
    )
