"""Facts about the last accepted firewall policy."""

from pyinfra.api.facts import FactBase

from ..nftables import POLICY_TOOL


class PolicyCurrent(FactBase[bool]):
    """Report whether the draft matches the active snapshot and passes validation."""

    default = bool

    def command(self) -> str:
        """Return the command that compares and validates the active policy."""
        return f"{POLICY_TOOL} check-current"

    def process(self, output: list[str]) -> bool:
        """Return whether the helper reports that the policy is current.

        Args:
            output: The lines the policy helper printed.

        Returns:
            True if the helper reports a match and successful validation.
        """
        return output == ["policy-current"]
