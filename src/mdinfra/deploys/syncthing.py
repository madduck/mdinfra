"""Install Syncthing and register its host requirements."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt

if TYPE_CHECKING:
    from collections.abc import Mapping

    from ..contexts import Firewall, Sysctl


@deploy(name="syncthing")
def ensure(
    sysctl: Sysctl,
    settings: Mapping[str, int] | None = None,
    *,
    firewall: Firewall | None = None,
) -> None:
    """Install Syncthing and request a per-user limit on file watches.

    This deployment does not manage a Syncthing service. The contexts apply
    their requirements on exit.

    Args:
        sysctl: Open context for kernel settings.
        settings: Set ``max_watchers`` to override the default of 262144.
        firewall: Open context that collects TCP 22000 and UDP 21027 for both IP
            families. If omitted or None, skip firewall registration.
    """
    sysctl.require(
        {"fs.inotify.max_user_watches": (settings or {}).get("max_watchers", 262144)},
        source="syncthing",
    )
    if firewall is not None:
        firewall.allow_port("syncthing/sync", port=22000, protocol="tcp")
        firewall.allow_port("syncthing/discovery", port=21027, protocol="udp")
    apt.packages(name="Install Syncthing", packages="syncthing", _sudo=True)
