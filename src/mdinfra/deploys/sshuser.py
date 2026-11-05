"""Deployments that prepare a host for SSH user sessions."""

from __future__ import annotations

from pyinfra.api.deploy import deploy
from pyinfra.context import host

from ..facts.server import UserID
from ..operations import systemd


@deploy()
def disable_systemd_user_session() -> None:
    """Mask the systemd service of the deployment user.

    Masking ``user@<uid>.service`` stops systemd from starting a per-user
    manager for the user the deployment runs as. The service is linked to
    ``/dev/null``, which also prevents it from starting as a dependency.

    The user ID is read from the :class:`mdinfra.facts.server.UserID` fact, and
    the service is masked through :func:`mdinfra.operations.systemd.mask`, so
    the operation is idempotent.
    """
    uid = host.get_fact(UserID)

    systemd.mask(unit=f"user@{uid}.service", _sudo=True)
