"""Shared host operations for both nftables deploy modes."""

from pyinfra.api.operation import OperationMeta
from pyinfra.context import host
from pyinfra.facts.files import FindFiles
from pyinfra.operations import apt, files

from ..nftables import INCLUDE_DIR, NFTABLES_DIR, RUNTIME_DIR

_DIRECTORIES = (
    (NFTABLES_DIR, "adm", "0770"),
    (f"{NFTABLES_DIR}/local.d", "adm", "0770"),
    (INCLUDE_DIR, "adm", "0770"),
    (RUNTIME_DIR, "root", "0755"),
)


def install_support() -> None:
    """Schedule installation of nftables and its managed directories."""
    apt.packages(name="Install nftables", packages="nftables", _sudo=True)
    for path, group, mode in _DIRECTORIES:
        files.directory(
            name=f"Ensure {path} exists",
            path=path,
            user="root",
            group=group,
            mode=mode,
            _sudo=True,
        )


def remove_stale(managed_paths: set[str]) -> list[OperationMeta]:
    """Schedule removal of unmanaged ``*.nft`` files and return the operations."""
    existing = host.get_fact(FindFiles, path=INCLUDE_DIR, fname="*.nft") or []
    return [
        files.file(name=f"Remove stale {path}", path=path, present=False, _sudo=True)
        for path in sorted(set(existing) - managed_paths)
    ]
