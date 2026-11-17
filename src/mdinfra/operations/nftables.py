"""Operations that write managed nftables configuration files."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from pyinfra.api.command import PyinfraCommand
from pyinfra.api.operation import operation
from pyinfra.operations import files

from ..nftables import ManagedFile
from ..util import get_template_loader, get_template_path


def _template_arguments(managed: ManagedFile) -> dict[str, Any]:
    """Return shared template arguments without the template variables."""
    # Pyinfra opens src without consulting the Jinja loader.
    return {
        "src": get_template_path(managed.template),
        "dest": managed.path,
        "user": managed.user,
        "group": managed.group,
        "mode": managed.mode,
        "create_remote_dir": False,
        "jinja_env_kwargs": {
            "loader": get_template_loader(),
            "autoescape": False,
            "trim_blocks": True,
            "lstrip_blocks": True,
        },
    }


@operation(is_idempotent=True)
def write_files(managed_files: tuple[ManagedFile, ...]) -> Generator[PyinfraCommand]:
    """Write managed templates as one operation with per-file comparisons.

    The operation keeps Pyinfra's template rendering, diffs, and file metadata.
    A failed command stops the batch. Files written before the failure remain
    on disk.

    Args:
        managed_files: Files to write, in execution order.

    Yields:
        Commands from Pyinfra's template operation for each managed file.
    """
    # Pyinfra stops change detection at the first yielded command. Prepare the
    # whole batch first so dry runs render every template and show every diff.
    commands = [
        command
        for managed in managed_files
        for command in files.template._inner(
            **_template_arguments(managed), **managed.context
        )
    ]
    yield from commands
