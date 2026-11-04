"""Facts about systemd units, which pyinfra.facts.systemd does not provide"""

from __future__ import annotations

from pyinfra.api.command import QuoteString, StringCommand
from pyinfra.api.facts import FactBase
from pyinfra.facts.systemd import _make_systemctl_cmd


class Enabled(FactBase[str]):
    """Return the enablement state of a systemd unit.

    The state is the raw output of ``systemctl is-enabled``, for example
    ``enabled``, ``disabled``, ``static``, ``masked``, or ``alias``. A unit is
    masked when this fact returns ``masked``.

    Args:
        unit: The name of the systemd unit to check.
        user_mode: Query the per-user systemd manager instead of the system
            manager.
        machine: The machine name to connect to.
        user_name: Connect to a specific user's systemd session.
    """

    def requires_command(self, *args: object, **kwargs: object) -> str:
        """Return the command the fact depends on.

        The arguments are ignored; the signature accepts the same keyword
        arguments as :meth:`command`, because pyinfra passes them through.

        Args:
            *args: Positional arguments, ignored.
            **kwargs: Keyword arguments, ignored.

        Returns:
            The name of the ``systemctl`` command.
        """
        return "systemctl"

    def command(
        self,
        unit: str,
        user_mode: bool = False,
        machine: str | None = None,
        user_name: str | None = None,
    ) -> StringCommand:
        """Return the shell command that reports the unit's enablement state.

        Args:
            unit: The name of the systemd unit to check.
            user_mode: Query the per-user systemd manager instead of the system
                manager.
            machine: The machine name to connect to.
            user_name: Connect to a specific user's systemd session.

        Returns:
            A shell command that prints the unit's enablement state.
        """
        systemctl_cmd = _make_systemctl_cmd(  # type: ignore[no-untyped-call]
            user_mode=user_mode,
            machine=machine,
            user_name=user_name,
        )
        return StringCommand(
            systemctl_cmd, "is-enabled", QuoteString(unit), "||", "true"
        )

    def process(self, output: list[str]) -> str:
        """Return the unit's enablement state.

        Args:
            output: The lines the command printed.

        Returns:
            The first line, stripped, or an empty string if there is no output.
        """
        return output[0].strip() if output else ""
