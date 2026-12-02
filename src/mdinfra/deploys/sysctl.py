"""Manage kernel settings on a host without service-specific requests."""

from collections.abc import Mapping

from pyinfra.api.deploy import deploy

from ..contexts.sysctl import Sysctl


@deploy(name="sysctl")
def ensure(settings: Mapping[str, int | str]) -> None:
    """Enforce explicit kernel settings and reload the host's sysctl service.

    The deploy owns the files and links in ``/etc/sysctl.d``. Use the context
    instead if other deploys need to add settings.

    Args:
        settings: Concrete sysctl keys and their required values.
    """
    with Sysctl(settings):
        pass
