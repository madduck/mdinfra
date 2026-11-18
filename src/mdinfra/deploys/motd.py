from io import StringIO
from pathlib import Path

from pyinfra.api.deploy import deploy
from pyinfra.operations import files

from ..constants import CACHE_PATH
from ..util import get_template_loader, get_template_path

_MOTD_FILE = CACHE_PATH / "motd"
_MOTD_HOOK = Path("/etc/update-motd.d/50-mdinfra")

_UPDATE_MOTD_SCRIPT = f"""
#!/bin/sh
exec cat {_MOTD_FILE} 2>/dev/null || :
"""


@deploy()
def ensure() -> None:
    files.directory(  # explicit directory to control file mode
        name="Ensure motd update hook dir exists",
        _sudo=True,
        path=_MOTD_HOOK.parent.__str__(),  # TODO: pathlib instead of str
        mode=755,
    )
    files.template(
        name="Drop motd update hook in place",
        _sudo=True,
        src=StringIO(_UPDATE_MOTD_SCRIPT),
        dest=_MOTD_HOOK.__str__(),  # TODO: pathlib instead of str
        user="mdinfra",
        group="nogroup",
        mode=755,
        create_remote_dir=False,
    )

    files.directory(  # explicit directory to control file mode
        name="Ensure motd cache dir exists",
        _sudo=True,
        path=_MOTD_FILE.parent.__str__(),  # TODO: pathlib instead of str
        user="mdinfra",
        group="nogroup",
        mode=755,
    )

    loader = get_template_loader()
    # pyinfra does not use the Jinja loader to resolve src.
    # TODO: remove once https://github.com/pyinfra-dev/pyinfra/issues/2055 is fixed
    files.template(
        name="Write the motd file",
        src=get_template_path("motd.j2"),
        dest=_MOTD_FILE.__str__(),  # TODO: pathlib instead of str
        mode=644,
        create_remote_dir=False,
        jinja_env_kwargs={"loader": loader},
    )
