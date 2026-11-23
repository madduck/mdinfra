"""Install Docker with optional host-firewall integration."""

from __future__ import annotations

from gettext import gettext as _
from shlex import quote
from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, systemd

from ..operations.files import ensure_directory, write_template
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile

if TYPE_CHECKING:
    from collections.abc import Callable

    from ..contexts.firewall import Firewall

_SYNC_UNIT = "docker-nftables-sync.service"
_UNIT_DIR = "/etc/systemd/system"


@deploy("docker")
def ensure(firewall: Firewall | None = None) -> None:
    """Install Docker Engine and Compose and optionally allow Docker bridges.

    The host firewall accepts bridge input and delegates forwarding to Docker.
    The integration discovers bridge names from the local daemon and restores
    the interface set after policy application, without restarting Docker.

    Args:
        firewall: Open firewall context. If omitted, only install the packages.

    Raises:
        ValueError: If the firewall flushes tables that Docker owns.
    """
    if firewall is not None:
        if firewall.enforce_entire_ruleset:
            raise ValueError(_("Docker requires enforce_entire_ruleset=False"))
        firewall.register_fragment(
            "docker", template="docker/integrate-with-docker.nft.j2", priority=20
        )
        firewall.after_apply("docker/sync", _sync_after_apply)
    apt.packages(
        name=_("Install Docker Engine and Compose"),
        packages=["docker-compose", "docker.io"],
        _sudo=True,
    )
    if firewall is not None:
        _install_firewall_integration(firewall)


def _install_firewall_integration(firewall: Firewall) -> None:
    drop_in_dirs = [f"{_UNIT_DIR}/{unit}.service.d" for unit in ("docker", "nftables")]
    for path in ("/usr/local/libexec", *drop_in_dirs):
        ensure_directory(path)
    write_template(
        ManagedFile(
            "/usr/local/libexec/sync-docker-nftables",
            "docker/sync-nftables.sh.j2",
            {**firewall.template_context, "shell_quote": quote},
            "0755",
            "root",
            "root",
        ),
        sudo=True,
    )
    units = [
        ManagedFile(
            f"{_UNIT_DIR}/{_SYNC_UNIT}",
            "docker/docker-nftables-sync.service.j2",
            {},
            "0644",
            "root",
            "root",
        ),
        *(
            ManagedFile(
                f"{path}/docker-nftables-sync.conf",
                "docker/sync-wanted.conf.j2",
                {},
                "0644",
                "root",
                "root",
            )
            for path in drop_in_dirs
        ),
    ]
    reload_if_changed(
        *(write_template(unit, sudo=True) for unit in units),
        name=_("Load the Docker firewall integration units"),
    )


def _sync_after_apply(policy_loaded: Callable[[], bool]) -> None:
    systemd.service(
        name=_("Sync Docker bridge interfaces after firewall application"),
        service=_SYNC_UNIT,
        running=True,
        restarted=True,
        _if=policy_loaded,
        _sudo=True,
    )
