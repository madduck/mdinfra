"""Manage kernel settings on a host without service-specific requests."""

from collections.abc import Mapping

from pyinfra.api.deploy import deploy

from ..contexts.sysctl import Sysctl


@deploy(name="sysctl")
def ensure(settings: Mapping[str, int | str]) -> None:
    """Configure global kernel settings and reload the host's sysctl service.

    The deploy groups live settings, file cleanup, and the global file write
    under ``Configure sysctl globals``. Use the context instead if other
    deploys need to add settings.

    Args:
        settings: Concrete sysctl keys and their required values.
    """
    with Sysctl(settings):
        pass
