"""Deploy Debian Postfix roles with managed Submission certificates."""

from __future__ import annotations

import re
from dataclasses import dataclass
from gettext import gettext as _
from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.context import host
from pyinfra.facts.apt import AptPackages
from pyinfra.facts.server import Command
from pyinfra.operations import apt, systemd
from pyinfra.operations import server as server_ops
from pyinfra.operations.util import any_changed

from ..facts.server import Hostname
from ..operations.files import write_files
from ..util import ManagedFile

if TYPE_CHECKING:
    from pyinfra.api.operation import OperationMeta

    from ..contexts.certificates import Certificates

_SERVICE = "postfix.service"
_CONFIG = "/etc/postfix"
_RELAY_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")


@dataclass(frozen=True, slots=True)
class Relay:
    """A Submission endpoint identified by its lower-case DNS name and port."""

    host: str
    port: int = 587

    def __post_init__(self) -> None:
        """Make sure this endpoint can be written as one Postfix nexthop."""
        if not _RELAY_HOST.fullmatch(self.host):
            raise ValueError(_("Invalid relay host: {host!r}").format(host=self.host))
        if not 1 <= self.port <= 65535:
            raise ValueError(_("Invalid relay port: {port}").format(port=self.port))


@dataclass(frozen=True, slots=True)
class SubmissionClient:
    """The relay and managed certificate a Postfix client uses."""

    relay: Relay
    certificate: str


def _install() -> None:
    if "postfix" not in host.get_fact(AptPackages, _sudo=False):
        # Let the role or the site supply main.cf. Do not start a stock listener.
        server_ops.shell(
            name=_("Leave Postfix configuration to the deployment"),
            commands="printf '%s\\n' 'postfix postfix/main_mailer_type select "
            "No configuration' | debconf-set-selections",
            _sudo=True,
        )
    apt.packages(name=_("Install Postfix"), packages="postfix", _sudo=True)


def _enable() -> None:
    systemd.service(
        name=_("Enable and start Postfix"),
        service=_SERVICE,
        enabled=True,
        running=True,
        _sudo=True,
    )


def _apply_changes(*writes: OperationMeta, restart: bool = False) -> None:
    action = "restart" if restart else "reload"
    server_ops.shell(
        name=_("Apply Postfix changes"),
        commands=f"postfix check && if systemctl is-active --quiet {_SERVICE}; "
        f"then systemctl {action} {_SERVICE}; fi",
        _if=any_changed(*writes),
        _sudo=True,
    )


@deploy(name="postfix-client")
def client(*, settings: SubmissionClient, certificates: Certificates) -> None:
    """Configure a loopback-only Postfix client for authenticated Submission.

    Args:
        settings: Outbound relay and primary name of the managed certificate.
        certificates: Open context in which the client certificate is declared.
    """
    tls = certificates.use(settings.certificate, service=_SERVICE)
    previous = host.get_fact(
        Command,
        command=f"if test -f {_CONFIG}/main.cf && command -v postconf >/dev/null; "
        "then postconf -hx inet_interfaces; fi",
        _sudo=True,
    )
    _install()

    def configuration() -> tuple[ManagedFile, ...]:
        return (
            ManagedFile(
                f"{_CONFIG}/main.cf",
                "postfix/client.main.cf.j2",
                {
                    "hostname": host.get_fact(Hostname, fqdn=True, _sudo=False),
                    "relay": settings.relay,
                    "tls": tls,
                },
                "0644",
                "root",
                "root",
            ),
        )

    config = write_files(
        name=_("Write Postfix client configuration"),
        managed_files=configuration,
        _sudo=True,
    )
    # Postfix needs a stop and start to change its listening addresses.
    _apply_changes(config, restart=previous != "loopback-only")
    _enable()
