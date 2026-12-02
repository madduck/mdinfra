"""Host operations for the firewall context."""

from collections.abc import Callable, Generator

from pyinfra.api.command import StringCommand
from pyinfra.api.host import Host
from pyinfra.api.operation import OperationMeta, operation
from pyinfra.context import host
from pyinfra.facts.files import FindFiles
from pyinfra.operations import apt, files

from ..nftables import INCLUDE_DIR, NFTABLES_DIR, POLICY_TOOL, RUNTIME_DIR, STATE_DIR
from .files import ensure_directory

_DIRECTORIES = (
    (NFTABLES_DIR, "adm", "0770"),
    (f"{NFTABLES_DIR}/local.d", "adm", "0770"),
    (INCLUDE_DIR, "adm", "0770"),
    (RUNTIME_DIR, "root", "0755"),
    (STATE_DIR, "root", "0700"),
    (POLICY_TOOL.rsplit("/", 1)[0], "root", "0755"),
)


def install_support() -> None:
    """Schedule installation of nftables and its managed directories."""
    apt.packages(name="Install nftables", packages="nftables", _sudo=True)
    for path, group, mode in _DIRECTORIES:
        ensure_directory(path, group=group, mode=mode)


def no_failed_operations(deployment_host: Host) -> Callable[[], bool]:
    """Return a runtime condition that rejects failed or ignored operations."""

    def successful() -> bool:
        result = deployment_host.state.results[deployment_host]
        return result.error_ops == 0 and result.ignored_error_ops == 0

    return successful


@operation()
def run_reload_callbacks(
    get_units: Callable[[], tuple[str, ...]],
) -> Generator[StringCommand]:
    """Restart the callback units for this host in one systemd job request.

    Args:
        get_units: Named function that returns this host's callback units.
            Pyinfra hashes the function name, so hosts share the operation.

    Yields:
        Command to restart the callback units.
    """
    yield StringCommand("systemctl", "restart", *get_units())


def remove_stale(managed_paths: set[str]) -> list[OperationMeta]:
    """List includes with sudo and schedule removal of unmanaged ``*.nft`` files."""
    existing = (
        host.get_fact(FindFiles, path=INCLUDE_DIR, fname="*.nft", _sudo=True) or []
    )
    return [
        files.file(name=f"Remove stale {path}", path=path, present=False, _sudo=True)
        for path in sorted(set(existing) - managed_paths)
    ]
