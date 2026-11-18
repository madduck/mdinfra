"""Install Mosh and optionally register its network requirements."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt

from ..nftables import port_range

if TYPE_CHECKING:
    from ..contexts.firewall import Firewall


@deploy("mosh")
def ensure(
    firewall: Firewall | None = None,
    require_ssh_connection: bool = True,
    portrange: tuple[int, int] = (60000, 61000),
) -> None:
    """Install Mosh and optionally request its UDP range from a firewall context.

    Args:
        firewall: Open firewall context that collects the host's requirements.
            If omitted or None, skip firewall registration.
        require_ssh_connection: Accept only sources recently seen on established
            inbound TCP/22 connections. This does not verify SSH authentication.
        portrange: Inclusive lower and upper UDP ports. Use matching ports
            when starting Mosh sessions. This does not configure the server.
    """
    if firewall is not None:
        firewall.register_fragment(
            "mosh",
            template="mosh/rule.j2",
            priority=21,
            context={
                "portrange": port_range(portrange),
                "require_ssh_connection": require_ssh_connection,
            },
        )
    apt.packages(name="Install mosh", packages="mosh", _sudo=True)
