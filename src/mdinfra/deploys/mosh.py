"""Install Mosh and optionally register its network requirements."""

from __future__ import annotations

from gettext import gettext as _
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
        require_ssh_connection: Accept only sources recently seen on established
            inbound TCP/22 connections. This does not verify SSH authentication.
        portrange: Inclusive lower and upper UDP ports. Use matching ports
            when starting Mosh sessions. This does not configure the server.
    """
    if firewall is not None:
        if not 1 <= portrange[0] <= portrange[1] <= 65535:
            raise ValueError(_("The port range must be between 1 and 65535"))
        firewall.register_fragment(
            "mosh",
            template="mosh/rule.j2",
            priority=21,
            context={
                "portrange": portrange,
                "require_ssh_connection": require_ssh_connection,
            },
        )
    apt.packages(name="Install mosh", packages="mosh", _sudo=True)
