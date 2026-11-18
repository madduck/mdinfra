from io import StringIO
from pathlib import Path

from pyinfra.api.deploy import deploy
from pyinfra.operations import files

from ..constants import CACHE_PATH
from ..operations.templates import write_template
from ..util import ManagedFile

_MOTD_FILE = CACHE_PATH / "motd"
_MOTD_HOOK = Path("/etc/update-motd.d/50-mdinfra")

_UPDATE_MOTD_SCRIPT = f"""#!/bin/sh
uid=$(/usr/bin/id -u) || exit 0
set -- /usr/bin/cat {_MOTD_FILE}
if [ "$uid" = 0 ]; then
    set -- /usr/bin/setpriv --reuid mdinfra --regid nogroup --clear-groups -- "$@"
fi
"$@" 2>/dev/null || :
"""


@deploy("motd")
def ensure() -> None:
    """Install a login hook that reads the message cache without root access."""
    files.directory(  # explicit directory to control file mode
        name="Ensure update hook dir exists",
        _sudo=True,
        path=str(_MOTD_HOOK.parent),
        user="root",
        group="root",
        mode="0755",
    )
    files.put(
        name="Put update hook in place",
        _sudo=True,
        src=StringIO(_UPDATE_MOTD_SCRIPT),
        dest=str(_MOTD_HOOK),
        user="root",
        group="root",
        mode="0755",
        create_remote_dir=False,
    )

    files.directory(  # explicit directory to control file mode
        name="Ensure cache dir exists",
        _sudo=True,
        path=str(_MOTD_FILE.parent),
        user="mdinfra",
        group="nogroup",
        mode="0755",
    )

    write_template(
        ManagedFile(str(_MOTD_FILE), "motd.j2", {}, mode="0644", user=None, group=None),
        name="Write the file",
        sudo=False,
    )
