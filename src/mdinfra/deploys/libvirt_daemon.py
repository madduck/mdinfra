"""Install libvirt's network daemons and their nftables integration.

The hooks maintain a set of libvirt bridge interfaces in the host firewall.
The firewall delegates forwarding on those interfaces to libvirt's own rules.
Services are not restarted, so the deployment does not interrupt running guests.
"""

from __future__ import annotations

from shlex import quote

from pyinfra.api.deploy import deploy
from pyinfra.context import host
from pyinfra.operations import apt, files, systemd

from ..nftables import INCLUDE_DIR, NftablesConfig
from ..util import get_template_loader, get_template_path

_HOOK_DIR = "/etc/libvirt/hooks"
_DROP_IN_DIR = "/etc/systemd/system/nftables.service.d"
_DROP_IN = f"{_DROP_IN_DIR}/run-before-libvirtd.conf"


@deploy()
def ensure() -> None:
    """Install the libvirt daemon with the nftables firewall backend.

    Install the network and nwfilter drivers, configure both backends, and
    install the hooks, firewall include, and systemd ordering rule. Reload
    systemd when the ordering rule changes. Do not restart services.

    The ``libvirt_daemon.bridge_interfaces`` host data supplies the initial
    bridge interfaces in the firewall set. It defaults to an empty list.
    Hooks add and remove interfaces when libvirt starts and stops networks.
    The table name comes from ``nftables.table_name``.
    """
    config = NftablesConfig.from_host_data(host.data.get("nftables", {}) or {})
    libvirt_data = host.data.get("libvirt_daemon", {}) or {}

    apt.packages(
        name="Install libvirt daemon and network drivers",
        packages=[
            "libvirt-daemon",
            "libvirt-daemon-driver-network",
            "libvirt-daemon-driver-nwfilter",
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
        "table_name": config.table_name,
        "shell_table_name": quote(config.table_name),
        "bridge_interfaces": libvirt_data.get("bridge_interfaces", []),
    }
    for template, path, group, mode in (
        ("libvirt-hook.sh.j2", f"{_HOOK_DIR}/network", "root", "0755"),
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
            "0440",
        ),
        ("run-before-libvirtd.conf.j2", _DROP_IN, "root", "0644"),
    ):
        installed = files.template(
            name=f"Write {path}",
            src=get_template_path(f"libvirt/{template}"),
            dest=path,
            user="root",
            group=group,
            mode=mode,
            create_remote_dir=False,
            jinja_env_kwargs={"loader": get_template_loader()},
            **context,
            _sudo=True,
        )
        if path == _DROP_IN:
            systemd.daemon_reload(
                name="Load the nftables ordering rule",
                _if=installed.did_change,
                _sudo=True,
            )
