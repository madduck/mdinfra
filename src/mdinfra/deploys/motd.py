from io import StringIO
from pathlib import Path

from pyinfra.api.deploy import deploy
from pyinfra.operations import files

from ..constants import CACHE_PATH
from ..util import get_template_loader, get_template_path

_MOTD_FILE = CACHE_PATH / "motd"
_MOTD_HOOK = Path("/etc/update-motd.d/50-mdinfra")

_UPDATE_MOTD_SCRIPT = f"#!/bin/sh\nexec cat {_MOTD_FILE}\n"


@deploy()
def ensure() -> None:
    """Install a root-owned login hook and render its message cache."""
    files.directory(  # explicit directory to control file mode
        name="Ensure motd update hook dir exists",
        _sudo=True,
        path=str(_MOTD_HOOK.parent),
        user="root",
        group="root",
        mode="0755",
    )
    files.put(
        name="Drop motd update hook in place",
        _sudo=True,
        src=StringIO(_UPDATE_MOTD_SCRIPT),
        dest=str(_MOTD_HOOK),
        user="root",
        group="root",
        mode="0755",
        create_remote_dir=False,
    )

    files.directory(  # explicit directory to control file mode
        name="Ensure motd cache dir exists",
        _sudo=True,
        path=str(_MOTD_FILE.parent),
        user="mdinfra",
        group="nogroup",
        mode="0755",
    )

    loader = get_template_loader()
    # pyinfra does not use the Jinja loader to resolve src.
    # TODO: remove once https://github.com/pyinfra-dev/pyinfra/issues/2055 is fixed
    files.template(
        name="Write the motd file",
        src=get_template_path("motd.j2"),
        dest=str(_MOTD_FILE),
        mode="0644",
        create_remote_dir=False,
        jinja_env_kwargs={"loader": loader},
    )
