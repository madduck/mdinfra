"""Install the host firewall blocklist and its administration command."""

from __future__ import annotations

from gettext import gettext as _
from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt

from ..constants import LIBEXEC_PATH, STATE_PATH
from ..nftables import STATE_DIR
from ..operations.files import ensure_directory, write_template
from ..util import ManagedFile

if TYPE_CHECKING:
    from ..contexts.firewall import Firewall

_BAN = "/usr/local/sbin/ban"
_LIBEXEC = LIBEXEC_PATH / "blocklist"
_RESTORE = str(_LIBEXEC / "restore-nftables")
_STATE = str(STATE_PATH / "blocklist")


@deploy(name="blocklist")
def ensure(*, firewall: Firewall) -> None:
    """Block selected inbound and forwarded sources and install ``ban``.

    Args:
        firewall: Open context that loads the blocklist and restores saved bans.
    """
    firewall.register_fragment(
        "blocklist", template="blocklist/blocklist.nft.j2", priority=5
    )
    # The name identifies the callback owner. The blocklist has no daemon.
    firewall.on_reload("mdinfra-blocklist.service", callback=_RESTORE)
    apt.packages(name=_("Install Python for ban"), packages="python3", _sudo=True)
    ensure_directory(str(_LIBEXEC))
    ensure_directory(_STATE, mode="0700")
    context = {
        **firewall.template_context,
        "ban_path": _BAN,
        "state_dir": _STATE,
        "policy_lock": f"{STATE_DIR}/lock",
        "nft_path": "/usr/sbin/nft",
    }
    for path, template in ((_BAN, "ban.py.j2"), (_RESTORE, "restore-nftables.sh.j2")):
        write_template(
            ManagedFile(
                path,
                f"blocklist/{template}",
                context,
                mode="0755",
                user="root",
                group="root",
                insert_after_line=1,
            ),
            sudo=True,
        )
