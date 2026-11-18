"""Deployments for Puppet on hosts that use systemd."""

from gettext import gettext as _

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, systemd

from ..operations.systemd import mask


@deploy(name="puppet")
def disable(purge: bool = False) -> None:
    """Stop Puppet and prevent systemd from starting it again.

    Args:
        purge: If True, purge the installed ``puppet-agent`` package with APT
            after masking the service.
    """
    systemd.service(
        name=_("Stop Puppet"),
        service="puppet.service",
        running=False,
        _sudo=True,
    )
    mask(name=_("Mask puppet.service"), unit="puppet.service", _sudo=True)
    if purge:
        apt.packages(
            name=_("Purge Puppet"),
            packages="puppet-agent",
            present=False,
            purge=True,
            _sudo=True,
        )
