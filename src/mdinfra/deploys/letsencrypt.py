"""Schedule Let's Encrypt certificate renewal and install a local inventory."""

from collections.abc import Callable, Generator, Mapping
from gettext import gettext as _
from hashlib import sha256
from shlex import quote

from jinja2 import Environment
from pyinfra.api.command import StringCommand
from pyinfra.api.deploy import deploy
from pyinfra.api.operation import OperationMeta, operation
from pyinfra.context import host
from pyinfra.facts.files import Directory, File, Sha256File
from pyinfra.facts.server import Command
from pyinfra.operations import apt, systemd
from pyinfra.operations import server as server_ops

from ..constants import (
    ACMECERT_HOME,
    CERTIFICATE_SUBSCRIBERS_PATH,
    LETSENCRYPT_CONFIG_PATH,
    LIBEXEC_PATH,
    LOG_PATH,
    PUBLISHED_CERTIFICATES_PATH,
    STATE_PATH,
)
from ..facts.server import Hostname
from ..operations.files import (
    ensure_directory,
    with_managed_header,
    write_files,
    write_template,
)
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile, get_template_loader

_DEPLOY_NAME = "letsencrypt"
_DOMAINS = str(LETSENCRYPT_CONFIG_PATH / "domains.txt")
_CREDENTIALS = "/etc/dehydrated/env"
_BASE_DIR = str(STATE_PATH / "letsencrypt")
_LOG = str(LOG_PATH / "letsencrypt")
_LIBEXEC = LIBEXEC_PATH / "letsencrypt"
_HOOK = str(_LIBEXEC / "dehydrated-hook")
CERTS_DIR = f"{_BASE_DIR}/certs"


def _replace_file(path: str, contents: str, *, group: str, mode: str) -> StringCommand:
    """Prepare the new file before replacing the destination."""
    return StringCommand(
        f"tmp=$(mktemp {quote(path)}.XXXXXX) && "
        "trap 'rm -f -- \"$tmp\"' EXIT && "
        f'cat > "$tmp" && chgrp {quote(group)} "$tmp" && chmod {quote(mode)} "$tmp" && '
        f'mv -fT -- "$tmp" {quote(path)}',
        _stdin=contents,
    )


def _file_matches(
    path: str, contents: str, *, user: str, group: str, mode: str
) -> bool:
    """Compare file metadata and contents with the operation's privileges."""
    current = host.get_fact(File, path=path)
    return bool(
        current
        and current["user"] == user
        and current["group"] == group
        and current["mode"] == int(mode)
        and host.get_fact(Sha256File, path=path)
        == sha256(contents.encode()).hexdigest()
    )


@operation()
def _write_without_diff(
    *,
    path: str,
    render: Callable[[], str],
    group: str,
    mode: str,
    header_line: int = 0,
) -> Generator[StringCommand]:
    """Replace a file atomically without displaying its old or new contents."""
    contents = with_managed_header(render(), insert_after_line=header_line)
    if not _file_matches(path, contents, user="root", group=group, mode=mode):
        yield _replace_file(path, contents, group=group, mode=mode)


@operation()
def _write_subscribers(render: Callable[[], str]) -> Generator[StringCommand]:
    """Replace the inventory only if it differs, with the acmecert account."""
    path, contents = str(CERTIFICATE_SUBSCRIBERS_PATH), render()
    # Planning can run before useradd. Never inspect this path as root.
    if host.get_fact(Command, command="getent passwd acmecert || true", _sudo=False):
        if _file_matches(
            path, contents, user="acmecert", group="acmecert", mode="0644"
        ):
            return
    yield _replace_file(path, contents, group="acmecert", mode="0644")


@operation()
def _register_account() -> Generator[StringCommand]:
    """Register the account unless the accounts directory exists."""
    if not host.get_fact(Directory, path=f"{_BASE_DIR}/accounts"):
        yield StringCommand(
            f"{_LIBEXEC}/dehydrated-wrapper --register --accept-terms",
            _sudo_user="acmecert",
        )


@operation()
def _queue_renewal(
    domains: Callable[[], list[str | list[str]]],
    prerequisites_changed: Callable[[], bool],
) -> Generator[StringCommand]:
    """Queue the service for setup changes, missing files or a failed run."""
    status = host.get_fact(
        Command,
        command="systemctl show -p ActiveState --value acmecert.service || true",
    )
    if status in ("active", "activating"):
        return

    if not prerequisites_changed() and status != "failed":
        # The timer owns routine expiry checks. Only look for missing files here.
        checks = " && ".join(
            f"test -s {quote(f'{CERTS_DIR}/{names[0]}/{filename}')}"
            for entry in domains()
            if (names := entry.split() if isinstance(entry, str) else entry)
            for filename in ("fullchain.pem", "privkey.pem")
        )
        # Dehydrated owns these paths and uses symlinks to select issued files.
        if not checks or host.get_fact(
            Command, command=f"{checks} && echo ready || true", _sudo_user="acmecert"
        ):
            return

    # Use the same unit as the timer so the two jobs cannot overlap.
    yield StringCommand("systemctl start --no-block acmecert.service")


@deploy(name=_DEPLOY_NAME)
def ensure(
    *,
    server: str,
    zone: str,
    tsig_key: str,
    domains: list[str | list[str]],
    hash_algo: str = "hmac-sha512",
    immediate: bool = True,
) -> None:
    """Configure dehydrated and schedule certificate renewal.

    Write the domain list to `/etc/letsencrypt/domains.txt`. If
    `/var/lib/mdinfra/letsencrypt/accounts` does not exist as a directory, register
    and accept the CA terms before installing the daily timer. CNAME records
    must point from each ACME challenge name to its record in the update zone.
    Use ``cert-info`` on the host to list its current certificates.
    Use ``Certificates`` to publish the files for services and reload them after
    changes.

    Args:
        server: DNS update server, optionally followed by a space and port.
        zone: DNS update zone, also used as the name of the TSIG key.
        tsig_key: Base64-encoded secret for signing DNS updates.
        domains: One string or list of names per certificate.
        hash_algo: Hash algorithm for signing DNS updates.
        immediate: Queue a renewal before installing the daily timer if setup
            changes, files are missing or the service is in a failed state.
    """
    _schedule_issuance(
        server=server,
        zone=zone,
        tsig_key=tsig_key,
        domains=domains,
        hash_algo=hash_algo,
        immediate=immediate,
    )


def _schedule_issuance(
    *,
    server: str,
    zone: str,
    tsig_key: str,
    domains: list[str | list[str]],
    hash_algo: str,
    immediate: bool,
    subscribers: Mapping[str, set[str]] | None = None,
    publication: tuple[OperationMeta, ...] = (),
) -> None:
    """Schedule issuance and, when supplied, install the subscriber inventory."""
    server_ops.group(
        name=_("Create the certificate renewal group"),
        group="acmecert",
        system=True,
        _sudo=True,
    )
    # Pyinfra's shell argument sets the login shell. It does not run commands.
    account = server_ops.user(  # nosec B604
        name=_("Create the certificate renewal account"),
        user="acmecert",
        group="acmecert",
        home=str(ACMECERT_HOME),
        ensure_home=False,
        shell="/usr/sbin/nologin",
        system=True,
        _sudo=True,
    )
    ensure_directory(str(ACMECERT_HOME), user="acmecert", group="acmecert", mode="2755")
    for path in (STATE_PATH, LOG_PATH, LIBEXEC_PATH):
        ensure_directory(str(path))
    state_dir = ensure_directory(
        _BASE_DIR, user="acmecert", group="acmecert", mode="0700"
    )
    ensure_directory(_LOG, user="acmecert", group="acmecert")
    packages = apt.packages(
        name=_("Install dehydrated, DNS tools and the certificate parser"),
        packages=["dehydrated", "bind9-dnsutils", "python3-cryptography"],
        _sudo=True,
    )
    ensure_directory(str(_LIBEXEC))
    ensure_directory(str(LETSENCRYPT_CONFIG_PATH))

    env = Environment(  # nosec B701
        loader=get_template_loader(), autoescape=False, keep_trailing_newline=True
    )
    if subscribers is not None:
        records = {name: sorted(units) for name, units in subscribers.items()}

        def render_subscribers() -> str:
            return env.get_template("letsencrypt/subscribers.json.j2").render(
                subscribers=records
            )

        _write_subscribers(
            render=render_subscribers,
            name=_("Install the certificate subscriber inventory"),
            _sudo=True,
            _sudo_user="acmecert",
        )

    def render_credentials() -> str:
        values = {
            "SERVER": server,
            "ZONE": zone,
            "TSIG_KEY": tsig_key,
            "HASH_ALGO": hash_algo,
        }
        return "".join(f"{key}={quote(value)}\n" for key, value in values.items())

    credentials = _write_without_diff(
        path=_CREDENTIALS,
        render=render_credentials,
        group="acmecert",
        mode="0640",
        name=_("Install DNS update credentials"),
        _sudo=True,
    )

    def managed_files() -> tuple[ManagedFile, ...]:
        fqdn: str = host.get_fact(Hostname, fqdn=True, _sudo=False)
        return (
            ManagedFile(
                f"{_LIBEXEC}/dehydrated-wrapper",
                "letsencrypt/dehydrated-wrapper.j2",
                {"log_dir": _LOG},
                "0755",
                "root",
                "root",
                insert_after_line=1,
            ),
            ManagedFile(
                f"{_LIBEXEC}/nsupdate-wrapper",
                "letsencrypt/nsupdate-wrapper.j2",
                {"env_path": _CREDENTIALS},
                "0755",
                "root",
                "root",
                insert_after_line=1,
            ),
            ManagedFile(
                "/usr/local/bin/cert-info",
                "letsencrypt/cert-info.py.j2",
                {
                    "issued_dir": CERTS_DIR,
                    "published_dir": str(PUBLISHED_CERTIFICATES_PATH),
                    "subscribers_path": str(CERTIFICATE_SUBSCRIBERS_PATH),
                },
                "0755",
                "root",
                "root",
                insert_after_line=1,
            ),
            ManagedFile(
                _DOMAINS,
                "letsencrypt/domains.txt.j2",
                {
                    "contents": "\n".join(
                        entry if isinstance(entry, str) else " ".join(entry)
                        for entry in domains
                    )
                },
                "0644",
                "root",
                "root",
            ),
            ManagedFile(
                "/etc/dehydrated/conf.d/mdinfra.sh",
                "letsencrypt/mdinfra.sh.j2",
                {
                    "contact_email": quote(f"root@{fqdn}"),
                    "domains_path": _DOMAINS,
                    "base_dir": _BASE_DIR,
                    "hook_path": _HOOK,
                },
                "0644",
                "root",
                "root",
            ),
        )

    configuration = write_files(
        managed_files=managed_files,
        name=_("Install dehydrated scripts and configuration"),
        _sudo=True,
    )

    def render_dns_hook() -> str:
        return env.get_template("letsencrypt/dehydrated-hook.j2").render(
            env_path=_CREDENTIALS,
        )

    # An existing hook can contain credentials. Replace it before widening access.
    hook = _write_without_diff(
        path=_HOOK,
        render=render_dns_hook,
        mode="0755",
        group="root",
        header_line=1,
        name=_("Install the DNS update hook"),
        _sudo=True,
    )

    registration = _register_account(
        name=_("Register the ACME account and accept the terms"),
        _sudo=True,
    )

    service_unit, timer_unit = (
        ManagedFile(
            f"/etc/systemd/system/{unit}",
            f"letsencrypt/{unit}.j2",
            {"base_dir": _BASE_DIR, "wrapper_path": _LIBEXEC / "dehydrated-wrapper"},
            "0644",
            "root",
            "root",
        )
        for unit in ("acmecert.service", "acmecert.timer")
    )
    service = write_template(service_unit, sudo=True)
    if immediate:
        reload_if_changed(service, name=_("Load the certificate renewal service"))

        def prerequisites_changed() -> bool:
            return any(
                op.changed
                for op in (
                    account,
                    state_dir,
                    packages,
                    credentials,
                    configuration,
                    hook,
                    registration,
                    service,
                    *publication,
                )
            )

        _queue_renewal(
            name=_("Queue certificate renewal without waiting for it to finish"),
            # Keep host-specific domains out of Pyinfra's operation hash.
            domains=lambda: domains,
            prerequisites_changed=prerequisites_changed,
            _sudo=True,
        )

    timer = write_template(timer_unit, sudo=True)
    pending_units = (timer,) if immediate else (service, timer)
    reload_if_changed(*pending_units, name=_("Load the certificate renewal units"))
    systemd.service(
        name=_("Enable and start the daily certificate renewal timer"),
        service="acmecert.timer",
        running=True,
        enabled=True,
        _sudo=True,
    )
