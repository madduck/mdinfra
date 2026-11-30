"""Deploy Debian Postfix roles with managed Submission certificates."""

from __future__ import annotations

import re
from dataclasses import dataclass
from gettext import gettext as _
from hashlib import sha256
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

from pyinfra.api.command import StringCommand
from pyinfra.api.deploy import deploy
from pyinfra.api.operation import operation
from pyinfra.context import host
from pyinfra.facts.apt import AptPackages
from pyinfra.facts.files import File, Sha256File
from pyinfra.facts.server import Command
from pyinfra.operations import apt, files, systemd
from pyinfra.operations import server as server_ops
from pyinfra.operations.util import any_changed
from pyinfra_collector.collector import FactCollector, fact_id
from pyinfra_collector.store import FactStore

from ..contexts.certificates import Certificate
from ..facts.server import Hostname
from ..facts.sslcert import SHA1PublicKeyFingerprint
from ..operations.files import with_managed_header, write_files
from ..util import ManagedFile

if TYPE_CHECKING:
    from collections.abc import Generator, Mapping

    from pyinfra.api.host import Host
    from pyinfra.api.operation import OperationMeta

    from ..contexts.certificates import Certificates

_SERVICE = "postfix.service"
_CONFIG = "/etc/postfix"
_RELAY_MAP = f"{_CONFIG}/relay_ccerts.hash"
_ROOT_MAP = f"{_CONFIG}/root-rewrite"
_RELAY_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
_MAIN_PARAMETER = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")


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
def client(
    *,
    settings: SubmissionClient,
    certificates: Certificates,
    root_recipient: str | None = None,
    postfix: Mapping[str, str] | None = None,
) -> None:
    """Configure a Postfix client for authenticated Submission.

    Args:
        settings: Outbound relay and primary name of the managed certificate.
        certificates: Open context in which the client certificate is declared.
        root_recipient: Address to use in place of root in mail addresses.
        postfix: Additional or replacement main.cf parameters with single-line
            string values. The deploy owns relayhost, smtp_tls_chain_files,
            and canonical_maps.

    Raises:
        ValueError: If the root recipient is empty or contains whitespace, or
            an override uses a managed parameter, invalid name, or line break.
    """
    if root_recipient is not None and (
        not root_recipient or any(character.isspace() for character in root_recipient)
    ):
        raise ValueError(_("The root recipient must be a single mailbox address"))
    overrides = postfix or {}
    for key, value in overrides.items():
        if key in {"relayhost", "smtp_tls_chain_files", "canonical_maps"}:
            raise ValueError(_("{key} is managed by the deploy").format(key=key))
        if not _MAIN_PARAMETER.fullmatch(key) or "\n" in value or "\r" in value:
            raise ValueError(_("Invalid main.cf entry for {key!r}").format(key=key))
    tls = certificates.use(settings.certificate, service=_SERVICE)
    parameters = {
        "compatibility_level": "3.6",
        "myhostname": host.get_fact(Hostname, fqdn=True, _sudo=False),
        "mydestination": "$myhostname, localhost.$mydomain, localhost",
        "inet_interfaces": "loopback-only",
        "mynetworks_style": "host",
        "smtpd_relay_restrictions": "permit_mynetworks, reject_unauth_destination",
        "relayhost": f"[{settings.relay.host}]:{settings.relay.port}",
        "smtp_tls_security_level": "secure",
        "smtp_tls_secure_cert_match": "nexthop",
        "smtp_tls_CAfile": "/etc/ssl/certs/ca-certificates.crt",
        "smtp_tls_chain_files": f"{tls.private_key}, {tls.fullchain}",
        "smtp_tls_mandatory_protocols": "TLSv1.3",
        "smtp_tls_mandatory_ciphers": "high",
        "smtp_tls_loglevel": "1",
        "alias_maps": "hash:/etc/aliases",
        "alias_database": "hash:/etc/aliases",
        **({"canonical_maps": f"texthash:{_ROOT_MAP}"} if root_recipient else {}),
        "biff": "no",
        "append_dot_mydomain": "no",
        "allow_percent_hack": "no",
        "disable_vrfy_command": "yes",
        "recipient_delimiter": "+",
        "smtpd_helo_required": "yes",
        "strict_rfc821_envelopes": "yes",
        **overrides,
    }
    previous = host.get_fact(
        Command,
        command=f"if test -f {_CONFIG}/main.cf && command -v postconf >/dev/null; "
        "then postconf -hx inet_interfaces; fi",
        _sudo=True,
    )
    _install()

    def configuration() -> tuple[ManagedFile, ...]:
        main = ManagedFile(
            f"{_CONFIG}/main.cf",
            "postfix/client.main.cf.j2",
            {"parameters": parameters},
            "0644",
            "root",
            "root",
        )
        if root_recipient is None:
            return (main,)
        return (
            ManagedFile(
                _ROOT_MAP,
                "postfix/root-rewrite.j2",
                {"recipient": root_recipient},
                "0644",
                "root",
                "root",
            ),
            main,
        )

    config = write_files(
        name=_("Write Postfix client configuration"),
        managed_files=configuration,
        _sudo=True,
    )
    if root_recipient is None:
        files.file(
            name=_("Remove the Postfix root rewrite map"),
            path=_ROOT_MAP,
            present=False,
            _sudo=True,
        )
    # Postfix needs a stop and start to change its listening addresses.
    _apply_changes(config, restart=previous != parameters["inet_interfaces"].strip())
    _enable()


def _collect_pins(relay: Relay, clients: Mapping[str, SubmissionClient]) -> str:
    selected = {
        node: config.certificate
        for node, config in clients.items()
        if config.relay == relay
    }
    by_certificate: dict[str, set[str]] = {}
    for node, certificate in selected.items():
        by_certificate.setdefault(certificate, set()).add(node)

    with FactStore(Path(":memory:")) as store:
        collector = FactCollector(store)
        for name, nodes in by_certificate.items():

            def include(node: Host, _fact: object, names: set[str] = nodes) -> bool:
                return node.name in names

            # The collector deduplicates by fact and arguments, not predicate.
            collector.collect(
                SHA1PublicKeyFingerprint,
                path=Certificate.for_name(name).fullchain,
                include=include,
                _sudo=True,
            )
        collector.run()
        pins = {
            node: pin
            for node, pin in store.latest_for(fact_id(SHA1PublicKeyFingerprint)).items()
            if isinstance(pin, str)
        }

    missing = sorted(selected.keys() - pins.keys())
    if missing:
        raise RuntimeError(
            _("Missing Submission fingerprints: {nodes}").format(
                nodes=", ".join(missing)
            )
        )
    return "".join(
        f"{bytes.fromhex(pins[node]).hex(':').upper()} {node}\n"
        for node in sorted(selected)
    )


@operation(is_idempotent=True)
def _write_relay_map(table: str) -> Generator[StringCommand]:
    """Compile the allowlist before replacing the live map and its source."""
    database = f"{_RELAY_MAP}.db"
    contents = with_managed_header(table)
    if host.get_fact(Sha256File, path=_RELAY_MAP) == sha256(
        contents.encode()
    ).hexdigest() and host.get_fact(File, path=database):
        return
    yield StringCommand(
        f"""set -eu
stage=$(mktemp -d {_CONFIG}/.relay-ccerts.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
source="$stage/relay_ccerts.hash"
cat > "$source"
postmap "hash:$source"
chmod 0644 -- "$source" "$source.db"
mv -fT -- "$source" {_RELAY_MAP}
mv -fT -- "$source.db" {database}""",
        _stdin=contents,
    )


@deploy(name="postfix-server")
def server(
    *,
    relay: Relay | None = None,
    clients: Mapping[str, SubmissionClient] | None = None,
    certificates: Certificates | None = None,
    certificate: str | None = None,
) -> None:
    """Install Postfix and manage an optional Submission client allowlist.

    The site owns all server configuration. If it uses the allowlist, point
    ``relay_clientcerts`` at ``hash:$config_directory/relay_ccerts.hash`` and
    set ``smtpd_tls_fingerprint_digest`` to ``sha1``.

    Args:
        relay: Endpoint clients use to reach this server. Required with clients.
        clients: Client settings keyed by inventory host. Only settings that
            name this relay contribute. Omit to leave the map unmanaged. An
            empty mapping publishes an empty map.
        certificates: Open context for the server certificate, if supplied.
        certificate: Primary name of the certificate used by the server.

    Raises:
        RuntimeError: If a selected client does not supply a usable fingerprint.
        ValueError: If collection or certificate subscription lacks required input.
    """
    table = None
    if clients is not None:
        if relay is None:
            raise ValueError(
                _("Specify the relay endpoint to collect Submission clients")
            )
        table = _collect_pins(relay, clients)
    if certificate is not None:
        if certificates is None:
            raise ValueError(
                _("Pass an open Certificates context for the Postfix certificate")
            )
        certificates.use(certificate, service=_SERVICE)

    _install()
    if table is not None:
        written = _write_relay_map(
            table=table, name=_("Build the Submission client map"), _sudo=True
        )
        _apply_changes(written)
    _enable()


@deploy(name="postfix-aliases")
def aliases(*, entries: Mapping[str, str]) -> None:
    """Write local mail aliases and rebuild the Postfix alias database.

    Args:
        entries: Complete mapping of local alias names to Postfix destinations.
    """
    path = "/etc/aliases"
    written = files.put(
        name=_("Write local mail aliases"),
        src=StringIO(
            with_managed_header(
                "".join(
                    f"{name}: {target}\n" for name, target in sorted(entries.items())
                )
            )
        ),
        dest=path,
        user="root",
        group="root",
        mode="0644",
        create_remote_dir=False,
        _sudo=True,
    )
    indexed = host.get_fact(File, path=f"{path}.db", _sudo=True) is not None
    built = server_ops.shell(
        name=_("Build the Postfix alias database"),
        commands="umask 022; newaliases",
        _if=any_changed(written) if indexed else None,
        _sudo=True,
    )
    _apply_changes(built)
