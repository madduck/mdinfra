"""Deploy root's home directory contents and command aliases."""

from collections.abc import Mapping
from gettext import gettext as _
from pathlib import Path

from pyinfra.api.deploy import deploy
from pyinfra.operations import files

from ..operations.files import write_executable


@deploy("rootconfig")
def ensure(
    homedir: Path | None = None, aliases: Mapping[str, str] | None = None
) -> None:
    """Sync root's home contents and install executable shell aliases.

    Args:
        homedir: Local directory to sync to ``/root`` without deleting remote
            files. Skip the sync if this is omitted or is not a directory.
        aliases: Script names mapped to shell commands. Install each script in
            ``/usr/local/sbin`` and pass its arguments to the command unchanged.
            Names must be valid filenames. Commands are trusted shell text.
    """
    if homedir is not None and homedir.is_dir():
        files.sync(
            name="Sync root's home directory contents",
            src=str(homedir.resolve()),
            dest="/root",
            delete=False,
            _sudo=True,
        )

    for key, value in (aliases or {}).items():
        write_executable(
            f"/usr/local/sbin/{key}",
            f'#!/bin/sh\nexec {value} "$@"\n',
            name=_("Install root command alias {key}").format(key=key),
            create_remote_dir=True,
        )
