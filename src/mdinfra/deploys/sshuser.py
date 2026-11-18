"""Deployments that prepare a host for SSH user sessions."""

from __future__ import annotations

from collections.abc import Generator
from gettext import gettext as _

from pyinfra.api.command import StringCommand
from pyinfra.api.deploy import deploy
from pyinfra.api.operation import operation
from pyinfra.context import host

from ..facts.server import UserID
from ..operations import systemd


@operation(is_idempotent=True)
def _mask_deployment_user_service() -> Generator[StringCommand]:
    """Resolve the host-specific unit after Pyinfra groups the operation."""
    # Look up the login user's UID, not the UID used for the privileged mask.
    uid = host.get_fact(UserID, _sudo=False)
    yield from systemd.mask._inner(unit=f"user@{uid}.service")


@deploy()
def disable_systemd_user_session() -> None:
    """Mask the systemd service of the deployment user.

    Masking ``user@<uid>.service`` stops systemd from starting a per-user
    manager for the user the deployment runs as. The service is linked to
    ``/dev/null``, which also prevents it from starting as a dependency.

    The operation reads the user ID without sudo and uses sudo to mask the
    service if needed. Pyinfra reports one operation across hosts, even when
    their user IDs differ.
    """
    _mask_deployment_user_service(
        name=_("Mask the deployment user's systemd service"), _sudo=True
    )
