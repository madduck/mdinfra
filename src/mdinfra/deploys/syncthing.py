"""Install Syncthing and register its network requirements."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt

if TYPE_CHECKING:
    from ..firewall import Firewall


@deploy()
def ensure(firewall: Firewall) -> None:
    """Install Syncthing and request TCP 22000 and UDP 21027.

    This deployment does not manage a Syncthing service. The firewall context
    applies the requirements for both IP families on exit.

    Args:
        firewall: Open firewall context that collects the host's requirements.
    """
    firewall.allow_port("syncthing/sync", port=22000, protocol="tcp")
    firewall.allow_port("syncthing/discovery", port=21027, protocol="udp")
    apt.packages(name="Install Syncthing", packages="syncthing", _sudo=True)
