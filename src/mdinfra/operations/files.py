"""Manage remote directories, executable files, and rendered templates."""

from __future__ import annotations

from collections.abc import Callable, Generator
from functools import partial
from gettext import gettext as _
from io import StringIO
from typing import Any

from jinja2 import FileSystemLoader
from pyinfra.api.command import PyinfraCommand
from pyinfra.api.operation import OperationMeta, operation
from pyinfra.operations import files

from ..util import ManagedFile, get_template_loader

# Capture the complete render, including local overrides, before Pyinfra
# compares or uploads it. Included templates do not get their own headers.
_MANAGED_TEMPLATE = (
    "{% set _mdinfra_text %}{% include _mdinfra_template %}{% endset %}"
    "{{ _mdinfra_header(_mdinfra_text) }}"
)


def with_managed_header(
    text: str,
    *,
    message: str = "Managed by mdinfra",
    comment: str | None = "# {}",
    insert_after_line: int = 0,
) -> str:
    """Add one ownership comment at the requested position.

    Args:
        text: Complete file contents.
        message: Text of the ownership comment.
        comment: Comment format with a placeholder for the message, or None.
        insert_after_line: Number of lines to keep above the comment. Use zero
            for the top of the file or one to keep an interpreter line first.

    Returns:
        The file contents including the comment, if enabled.
    """
    if comment is None:
        return text

    header = comment.format(message) + "\n"
    lines = text.splitlines(keepends=True)
    prefix = "".join(lines[:insert_after_line])
    body = "".join(lines[insert_after_line:])
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    return prefix + (body if body.startswith(header) else header + body)


def ensure_directory(
    path: str,
    *,
    user: str = "root",
    group: str = "root",
    mode: str = "0755",
    name: str | None = None,
) -> OperationMeta:
    """Create or update a directory with sudo.

    Args:
        path: Remote directory path.
        user: Account that owns the directory.
        group: Group that owns the directory.
        mode: Directory permissions as an octal string.
        name: Operation label. The default label includes the path.

    Returns:
        Pyinfra metadata for the directory operation.
    """
    return files.directory(
        name=name or _("Ensure {path} exists").format(path=path),
        path=path,
        user=user,
        group=group,
        mode=mode,
        _sudo=True,
    )


def write_executable(
    path: str, content: str, *, name: str | None = None, create_remote_dir: bool = False
) -> OperationMeta:
    """Install a root-owned script with an interpreter line and mode 0755.

    Args:
        path: Remote file path.
        content: Complete script, starting with its interpreter line.
        name: Operation label.
        create_remote_dir: Let Pyinfra create the parent directory if needed.

    Returns:
        Pyinfra metadata for the file operation.
    """
    return files.put(
        name=name or _(f"Install {path}"),
        src=StringIO(with_managed_header(content, insert_after_line=1)),
        dest=path,
        user="root",
        group="root",
        mode="0755",
        create_remote_dir=create_remote_dir,
        _sudo=True,
    )


def _template_arguments(
    managed: ManagedFile, loader: FileSystemLoader, trim: bool
) -> dict[str, Any]:
    return {
        "src": StringIO(_MANAGED_TEMPLATE),
        "_mdinfra_template": managed.template,
        "_mdinfra_header": partial(
            with_managed_header,
            comment=managed.comment,
            insert_after_line=managed.insert_after_line,
        ),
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
    managed_files: tuple[ManagedFile, ...] | Callable[[], tuple[ManagedFile, ...]],
    *,
    trim: bool = False,
) -> Generator[PyinfraCommand]:
    """Write managed templates as one operation with per-file comparisons.

    The operation keeps Pyinfra's template rendering, diffs, and file metadata.
    A failed command stops the batch. Files written before the failure remain
    on disk.

    Args:
        managed_files: Files to write, in execution order, or a named function
            that returns them. Pyinfra 3.11 hashes the function name instead of
            the returned files, so hosts can share an operation.
        trim: Trim whitespace around Jinja blocks.

    Yields:
        Commands from Pyinfra's template operation for each managed file.
    """
    if callable(managed_files):
        managed_files = managed_files()

    # Keep the loader out of the arguments that Pyinfra hashes.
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
