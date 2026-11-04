"""Facts about the host system, which pyinfra.facts.server does not provide"""

from __future__ import annotations

from pyinfra.api.facts import FactBase


class Hostname(FactBase[str]):
    """Return the hostname of the host.

    The short hostname is returned by default. Pass ``fqdn=True`` to get the
    fully-qualified domain name instead.

    Args:
        fqdn: Return the fully-qualified domain name rather than the short
            hostname.

    Yields:
        The hostname as printed by ``hostname``.
    """

    def command(self, fqdn: bool = False) -> str:
        """Return the shell command that prints the hostname.

        Args:
            fqdn: Return the fully-qualified domain name rather than the short
                hostname.

        Returns:
            A shell command that prints the hostname.
        """
        return "hostname --fqdn" if fqdn else "hostname"

    def process(self, output: list[str]) -> str:
        """Return the hostname from the command output.

        Args:
            output: The lines the command printed.

        Returns:
            The first line of the output.
        """
        return output[0]


class UserID(FactBase[int]):
    """Return the numeric user ID of a user.

    The user ID of the user the deployment runs as is returned by default.
    Pass ``username`` to look up a different user instead.

    Args:
        username: The name of the user whose ID to return. Defaults to the
            user the deployment runs as.

    Yields:
        The numeric user ID as printed by ``id --user``.
    """

    def command(self, username: str | None = None) -> str:
        """Return the shell command that prints the user ID.

        Args:
            username: The name of the user whose ID to return. Defaults to the
                user the deployment runs as.

        Returns:
            A shell command that prints the numeric user ID.
        """
        return "id --user" if username is None else f"id --user {username}"

    def process(self, output: list[str]) -> int:
        """Return the user ID from the command output.

        Args:
            output: The lines the command printed.

        Returns:
            The numeric user ID from the first line of the output.
        """
        return int(output[0])
