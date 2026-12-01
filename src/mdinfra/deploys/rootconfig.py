"""Deploy root's home directory contents and command aliases."""

from collections.abc import Callable, Generator, Mapping
from gettext import gettext as _
from io import StringIO
from pathlib import Path

from pyinfra.api.command import PyinfraCommand
from pyinfra.api.deploy import deploy
from pyinfra.api.operation import operation
from pyinfra.operations import files

from ..operations.files import with_managed_header


@operation()
def _install_aliases(
    *, get_aliases: Callable[[], Mapping[str, str]]
) -> Generator[PyinfraCommand]:
    """Install the alias scripts as one operation with per-file comparisons."""
    # Compare every file before yielding so dry runs can show every diff.
    commands = [
        command
        for key, value in get_aliases().items()
        for command in files.put._inner(
            src=StringIO(
                with_managed_header(
                    f'#!/bin/sh\nexec {value} "$@"\n', insert_after_line=1
                )
            ),
            dest=f"/usr/local/sbin/{key}",
            user="root",
            group="root",
            mode="0755",
            create_remote_dir=True,
        )
    ]
    yield from commands


@deploy("rootconfig")
def ensure(
    homedir: Path | None = None, aliases: Mapping[str, str] | None = None
) -> None:
    """Sync root's home contents and install executable shell aliases.

    Args:
        homedir: Local directory to sync to ``/root`` without deleting remote
            files. Skip the sync if this is omitted or is not a directory.
        aliases: Script names mapped to shell commands. Install all scripts in
            ``/usr/local/sbin`` in one operation. Each script passes its arguments
            to its command unchanged. Names must be valid filenames. Commands
            are trusted shell text.
    """
    if homedir is not None and homedir.is_dir():
        files.sync(
            name="Sync root's home directory contents",
            src=str(homedir.resolve()),
            dest="/root",
            delete=False,
            _sudo=True,
        )

    if aliases:
        # Pyinfra hashes the function name, not the host's alias mapping.
        def host_aliases() -> Mapping[str, str]:
            return aliases

        _install_aliases(
            get_aliases=host_aliases, name=_("Install root command aliases"), _sudo=True
        )
