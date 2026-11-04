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
