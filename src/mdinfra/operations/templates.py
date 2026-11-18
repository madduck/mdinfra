"""Install package or local override templates through Pyinfra."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from jinja2 import FileSystemLoader
from pyinfra.api.command import PyinfraCommand
from pyinfra.api.operation import OperationMeta, operation
from pyinfra.operations import files

from ..util import ManagedFile, get_template_loader, get_template_path


def _template_arguments(
    managed: ManagedFile, loader: FileSystemLoader, trim: bool
) -> dict[str, Any]:
    # Pyinfra opens src without consulting the Jinja loader.
    return {
        "src": get_template_path(managed.template, loader=loader),
        "dest": managed.path,
        "user": managed.user,
        "group": managed.group,
        "mode": managed.mode,
        "create_remote_dir": False,
        "jinja_env_kwargs": {
            "loader": loader,
            "autoescape": False,
            "trim_blocks": trim,
            "lstrip_blocks": trim,
        },
    }


def write_template(
    managed: ManagedFile, *, sudo: bool, trim: bool = False, name: str | None = None
) -> OperationMeta:
    """Schedule one template write with the same loader for source and includes.

    Args:
        managed: Remote destination, template and file metadata.
        sudo: Use sudo on the host.
        trim: Trim whitespace around Jinja blocks.
        name: Operation label. Default to the destination path.

    Returns:
        Pyinfra metadata for the scheduled operation.
    """
    return write_files(
        managed_files=(managed,),
        trim=trim,
        name=name or f"Write {managed.path}",
        _sudo=sudo,
    )


@operation(is_idempotent=True)
def write_files(
    managed_files: tuple[ManagedFile, ...], *, trim: bool = False
) -> Generator[PyinfraCommand]:
    """Write managed templates as one operation with per-file comparisons.

    The operation keeps Pyinfra's template rendering, diffs, and file metadata.
    A failed command stops the batch. Files written before the failure remain
    on disk.

    Args:
        managed_files: Files to write, in execution order.
        trim: Trim whitespace around Jinja blocks.

    Yields:
        Commands from Pyinfra's template operation for each managed file.
    """
    # Build the loader after Pyinfra hashes the operation arguments. Distinct
    # loader instances would otherwise give the same write a new ID per host.
    loader = get_template_loader()
    # Pyinfra stops change detection at the first yielded command. Prepare the
    # whole batch first so dry runs render every template and show every diff.
    commands = [
        command
        for managed in managed_files
        for command in files.template._inner(
            **_template_arguments(managed, loader, trim), **managed.context
        )
    ]
    yield from commands
