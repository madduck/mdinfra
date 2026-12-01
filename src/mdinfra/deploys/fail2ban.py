"""Install Fail2Ban with nftables rules and limited sudo access."""

from __future__ import annotations

from gettext import gettext as _
from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, server, systemd
from pyinfra.operations.util import any_changed

from ..constants import LIBEXEC_PATH
from ..operations.files import ensure_directory, write_files
from ..util import ManagedFile

if TYPE_CHECKING:
    from ..contexts.firewall import Firewall
    from ..contexts.sudoers import Sudoers

_GROUP = "f2badmin"
_CONFIG = "/etc/fail2ban"
_SERVICE = "fail2ban.service"
_LIBEXEC = LIBEXEC_PATH / "fail2ban"
_RESTORE = _LIBEXEC / "restore-nftables"


@deploy(name="fail2ban")
def ensure(*, firewall: Firewall, sudoers: Sudoers) -> None:
    """Install and enable Fail2Ban for SSH failures and repeated bans.

    Fail2Ban owns a separate nftables table. A full firewall load restarts
    the jails so they restore active bans from the Fail2Ban database.

    Args:
        firewall: Open firewall context that runs the recovery command.
        sudoers: Open sudoers context that grants access to ``f2badmin``.
    """
    firewall.on_reload(_SERVICE, callback=str(_RESTORE))
    sudoers.register_fragment(
        "01-fail2ban", template="fail2ban/sudoers.j2", context={"group": _GROUP}
    )
    apt.packages(
        name=_("Install Fail2Ban and its nftables and journal dependencies"),
        packages=["fail2ban", "nftables", "python3-systemd"],
        _sudo=True,
    )
    server.group(
        name=_("Create the Fail2Ban admin group"), group=_GROUP, system=True, _sudo=True
    )
    ensure_directory(str(_LIBEXEC))
    write_files(
        name=_("Install the Fail2Ban command wrappers"),
        managed_files=tuple(
            ManagedFile(path, template, {}, "0755", "root", "root", insert_after_line=1)
            for path, template in (
                ("/usr/local/bin/f2b", "fail2ban/f2b.sh.j2"),
                (str(_RESTORE), "fail2ban/restore-nftables.sh.j2"),
            )
        ),
        _sudo=True,
    )
    configuration = write_files(
        name=_("Write the Fail2Ban configuration"),
        managed_files=(
            ManagedFile(
                f"{_CONFIG}/action.d/nftables-common.local",
                "fail2ban/nftables-common.local.j2",
                firewall.template_context,
                "0644",
                "root",
                "root",
            ),
            *(
                ManagedFile(
                    f"{_CONFIG}/{path}",
                    f"fail2ban/{template}.j2",
                    {},
                    "0644",
                    "root",
                    "root",
                )
                for path, template in (
                    ("fail2ban.d/50-mdinfra.conf", "logging.conf"),
                    ("jail.d/recidive.conf", "recidive.conf"),
                    ("jail.d/sshd.conf", "sshd.conf"),
                )
            ),
        ),
        _sudo=True,
    )
    systemd.service(
        name=_("Enable and start Fail2Ban"),
        service=_SERVICE,
        running=True,
        enabled=True,
        _sudo=True,
    )
    server.shell(
        name=_("Load the updated Fail2Ban configuration"),
        commands="/usr/bin/fail2ban-client reload --restart",
        _if=any_changed(configuration),
        # systemd can report the service active before its socket is ready.
        _retries=3,
        _retry_delay=1,
        _sudo=True,
    )
