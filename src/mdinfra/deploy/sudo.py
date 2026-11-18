"""Install sudo and manage its sudoers policy."""

from __future__ import annotations

from pyinfra.api.deploy import deploy

from ..constants import PROJECT_NAME
from ..contexts import sudoers as _sudoers
from ..contexts.sudoers import SudoConfig as SudoConfig

_DEFAULT_CONFIG = SudoConfig()


@deploy(name="sudo")
def ensure(
    *,
    config: SudoConfig = _DEFAULT_CONFIG,
    no_password_group: str | None = None,
    username: str = PROJECT_NAME,
    sudoers: _sudoers.Sudoers | None = None,
) -> None:
    """Install sudo and replace the managed rules with the collected policy.

    Args:
        config: Values for the managed sudoers defaults.
        no_password_group: System group to create and grant passwordless sudo.
            If None, omit the group fragment.
        username: Existing account to grant passwordless sudo without a terminal.
        sudoers: Open context for this host, if other deploys register fragments.
            If None, install only the built-in policy.
    """
    if sudoers is None:
        with _sudoers.Sudoers() as sudoers:
            sudoers._configure(config, no_password_group, username)
    else:
        sudoers._configure(config, no_password_group, username)
