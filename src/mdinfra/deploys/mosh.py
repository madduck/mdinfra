"""Install Mosh and optionally register its network requirements."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt

if TYPE_CHECKING:
    from ..firewall import Firewall


@deploy()
def ensure(
    firewall: Firewall | None = None,
    require_ssh_connection: bool = True,
    portrange: tuple[int, int] = (60000, 61000),
) -> None:
    """Install Mosh and optionally request its UDP range from a firewall context.

    Args:
        firewall: Open firewall context that collects the host's requirements.
            If omitted or None, skip firewall registration.
        require_ssh_connection: Accept only sources recently recorded by SSH.
        portrange: Inclusive lower and upper UDP ports. Use matching ports
            when starting Mosh sessions. This does not configure the server.
    """
    if firewall is not None:
        firewall.allow_mosh(
            portrange=portrange, require_ssh_connection=require_ssh_connection
        )
    apt.packages(name="Install mosh", packages="mosh", _sudo=True)
