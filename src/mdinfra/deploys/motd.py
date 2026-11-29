from pathlib import Path

from pyinfra.api.deploy import deploy

from ..constants import CACHE_PATH
from ..operations.files import ensure_directory, write_executable, write_template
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
    ensure_directory(str(_MOTD_HOOK.parent))
    write_executable(str(_MOTD_HOOK), _UPDATE_MOTD_SCRIPT)

    ensure_directory(
        str(_MOTD_FILE.parent),
        user="mdinfra",
        group="nogroup",
    )

    write_template(
        ManagedFile(
            str(_MOTD_FILE),
            "motd.j2",
            {},
            mode="0644",
            user=None,
            group=None,
            comment=None,
        ),
        sudo=False,
    )
