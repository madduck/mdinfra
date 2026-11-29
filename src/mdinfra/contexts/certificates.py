"""Collect certificates and the systemd services that use them on one host."""

import re
from dataclasses import dataclass
from gettext import gettext as _
from shlex import join
from typing import Self

from ..constants import (
    CERTIFICATE_SUBSCRIBERS_PATH,
    CONFIG_PATH,
    LIBEXEC_PATH,
    PUBLISHED_CERTIFICATES_PATH,
)
from ..deploys import letsencrypt
from ..operations.files import ensure_directory, write_files, write_template
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile
from ._base import DeployContext

_LIBEXEC = LIBEXEC_PATH / "certificates"
_PUBLISHER = str(_LIBEXEC / "publish")
_SYSTEMD = "/etc/systemd/system"
_DROP_IN = f"{_SYSTEMD}/acmecert.service.d"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
_GROUP = re.compile(r"[a-zA-Z_][a-zA-Z0-9_-]*")
_UNIT = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]*(?:@[a-zA-Z0-9_.:-]+)?\.service")


@dataclass(frozen=True, slots=True)
class Certificate:
    """Paths to a certificate chain and private key on the target host."""

    fullchain: str
    private_key: str

    @classmethod
    def for_name(cls, name: str) -> Self:
        """Locate published files without opening a context or subscribing a service.

        Args:
            name: Lowercase primary DNS name without a wildcard.

        Returns:
            The expected chain and key paths on the target host.

        Raises:
            ValueError: If the primary name is not a valid DNS name.
        """
        if not _DOMAIN.fullmatch(name):
            raise ValueError(_("Invalid DNS name: {name!r}").format(name=name))
        path = f"{PUBLISHED_CERTIFICATES_PATH}/{name}/current"
        return cls(f"{path}/fullchain.pem", f"{path}/privkey.pem")


class Certificates(DeployContext[tuple[tuple[str, ...], str]]):
    """
    Issue and publish certificates, then notify subscribed services.

    Schedule publisher setup under ``certificates`` before renewal setup under
    ``letsencrypt``. Install the configured subscribers for the local inventory.
    """

    _name = "certificates"

    def __init__(
        self,
        *,
        server: str,
        zone: str,
        tsig_key: str,
        hash_algo: str = "hmac-sha512",
        immediate: bool = True,
    ) -> None:
        """Set the renewal configuration for this host.

        Args:
            server: DNS update server, optionally followed by a space and port.
            zone: DNS update zone and TSIG key name.
            tsig_key: Base64-encoded secret for signing DNS updates.
            hash_algo: Hash algorithm for signing DNS updates.
            immediate: Queue renewal in the background as part of the deploy.
        """
        super().__init__()
        self._server = server
        self._zone = zone
        self._tsig_key = tsig_key
        self._hash_algo = hash_algo
        self._immediate = immediate
        self._subscribers: dict[str, set[str]] = {}

    def issue(self, name: str, *alt_names: str, group: str = "root") -> None:
        """Declare one certificate and who can read its published files.

        The publisher installs the files even if no service subscribes.

        Args:
            name: Lowercase primary DNS name without a wildcard.
            *alt_names: Additional DNS names, which can start with ``*.``.
            group: Existing group allowed to read the files. Defaults to root.

        Raises:
            RuntimeError: If the context is not open on the current host.
            ValueError: If the declaration is invalid or conflicts with another.
        """
        self._require_open()
        for domain in (name, *(alt.removeprefix("*.") for alt in alt_names)):
            if not _DOMAIN.fullmatch(domain):
                raise ValueError(
                    _("Invalid DNS name: {domain!r}").format(domain=domain)
                )
        if not _GROUP.fullmatch(group):
            raise ValueError(_("Invalid group name: {group!r}").format(group=group))
        self._register(name, (alt_names, group))

    def use(self, name: str, *, service: str) -> Certificate:
        """Subscribe a systemd service and return the paths for its configuration.

        Args:
            name: Primary name of a certificate declared with ``issue``.
            service: Literal systemd service unit, including ``.service``.

        Returns:
            The chain and key paths on the target host. The files first appear
            after successful issuance and publication.

        Raises:
            RuntimeError: If the context is not open on the current host.
            ValueError: If the certificate is undeclared or the unit name is invalid.
        """
        self._require_open()
        if name not in self._fragments:
            raise ValueError(
                _("Declare the certificate for {name!r} first").format(name=name)
            )
        if not _UNIT.fullmatch(service):
            raise ValueError(
                _("Invalid systemd service unit: {unit!r}").format(unit=service)
            )
        self._subscribers.setdefault(name, set()).add(service)
        return Certificate.for_name(name)

    def _finalise(self) -> None:
        for path in (
            CONFIG_PATH,
            CERTIFICATE_SUBSCRIBERS_PATH.parent,
            _LIBEXEC,
            _DROP_IN,
        ):
            ensure_directory(str(path))

        def publisher_files() -> tuple[ManagedFile, ...]:
            subscribers = {
                name: sorted(units) for name, units in self._subscribers.items()
            }
            certificates = [
                join((name, group, *subscribers.get(name, [])))
                for name, (_, group) in sorted(self._fragments.items())
            ]
            services = {unit for units in subscribers.values() for unit in units}
            return (
                ManagedFile(
                    _PUBLISHER,
                    "letsencrypt/publish.j2",
                    {
                        "certificates": certificates,
                        "units": join(sorted(services)),
                        "source_dir": letsencrypt.CERTS_DIR,
                    },
                    "0755",
                    "root",
                    "root",
                    insert_after_line=1,
                ),
                ManagedFile(
                    str(CERTIFICATE_SUBSCRIBERS_PATH),
                    "letsencrypt/subscribers.json.j2",
                    {"subscribers": subscribers},
                    "0644",
                    "root",
                    "root",
                    comment=None,
                ),
            )

        write_files(
            managed_files=publisher_files,
            trim=True,
            name=_("Install the certificate publisher and its subscriptions"),
            _sudo=True,
        )
        publisher, hook = (
            write_template(
                ManagedFile(
                    path,
                    f"letsencrypt/{template}.j2",
                    {
                        "publisher_path": _PUBLISHER,
                        "state_directory": PUBLISHED_CERTIFICATES_PATH.relative_to(
                            "/var/lib"
                        ),
                    },
                    "0644",
                    "root",
                    "root",
                ),
                sudo=True,
            )
            for path, template in (
                (f"{_SYSTEMD}/acmecert-publish.service", "acmecert-publish.service"),
                (
                    f"{_DROP_IN}/50-publish-certificates.conf",
                    "publish-certificates.conf",
                ),
            )
        )
        reload_if_changed(
            publisher, hook, name=_("Load the certificate publisher units")
        )

    def _schedule(self) -> None:
        super()._schedule()
        with self._deploy_scope(letsencrypt._DEPLOY_NAME, in_deploy=True):
            letsencrypt._schedule_issuance(
                server=self._server,
                zone=self._zone,
                tsig_key=self._tsig_key,
                hash_algo=self._hash_algo,
                domains=[
                    [name, *alternatives]
                    for name, (alternatives, _) in self._fragments.items()
                ],
                immediate=self._immediate,
            )
