"""Test certificate subscriptions and the Debian publication service."""

import json
from grp import getgrgid
from hashlib import sha256
from io import IOBase
from os import getgid
from pathlib import Path
from shlex import quote
from stat import S_IMODE
from subprocess import CompletedProcess, run  # nosec B404
from typing import Any, cast

import pytest
from pyinfra.api.command import StringCommand
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy, deploy
from pyinfra.api.host import Host
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput
from pyinfra.context import host as current_host

from mdinfra.contexts.certificates import Certificates

_WEB = "example.org"
_MAIL = "mail.example.org"
_UNSUBSCRIBED = "host.example.org"
_NGINX = "nginx.service"
_DOVECOT = "dovecot.service"
_POSTFIX = "postfix@main.service"
_ACCOUNT = "acmecert.service"
_PUBLISH = "acmecert-publish.service"
_SCRIPT = "/usr/local/libexec/mdinfra/certificates/publish"
_HOME = "/var/lib/acmecert"
_SUBSCRIBERS = f"{_HOME}/subscribers.json"
_LOOK_UP_ACCOUNT = "getent passwd acmecert || true"
_DATA = "/var/lib/mdinfra/certificates"
_SYSTEMD = "/etc/systemd/system"
RESPONSES = {
    "fake_responses": {
        "uname -s": "Linux",
        "command -v useradd": "/usr/sbin/useradd",
        "hostname --fqdn": "host.example.org",
    },
}


def _certificates(*, immediate: bool = True) -> Certificates:
    return Certificates(
        server="dns.example.org",
        zone="validation.example.org",
        tsig_key="dGVzdA==",
        immediate=immediate,
    )


@pytest.fixture
def uploads(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Capture the files uploaded to the fake host."""
    uploads: dict[str, str] = {}
    put_file = FakeConnector.put_file
    run_shell_command = FakeConnector.run_shell_command

    def upload(
        connector: FakeConnector, source: str | IOBase, dest: str, **kwargs: Any
    ) -> bool:
        assert isinstance(source, IOBase)
        uploads[dest] = source.read()
        source.seek(0)
        assert kwargs["_sudo"] is True
        return put_file(connector, source, dest, **kwargs)

    def run_command(
        connector: FakeConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if str(command) == _LOOK_UP_ACCOUNT:
            assert kwargs["_sudo"] is False
        elif _SUBSCRIBERS in str(command):
            assert kwargs["_sudo"] is True
            assert kwargs["_sudo_user"] == "acmecert"
        if str(command).endswith(f'mv -fT -- "$tmp" {_SUBSCRIBERS}'):
            uploads[_SUBSCRIBERS] = kwargs["_stdin"]
            assert kwargs["_sudo"] is True
            assert kwargs["_sudo_user"] == "acmecert"
        return run_shell_command(connector, command, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    monkeypatch.setattr(FakeConnector, "run_shell_command", run_command)
    return uploads


@pytest.fixture
def installed(state: State, uploads: dict[str, str]) -> dict[str, str]:
    """Install certificates with and without service subscribers."""

    def configure() -> None:
        group = getgrgid(getgid()).gr_name
        with _certificates() as certs:
            certs.issue(_WEB, "www.example.org", "*.example.org", group=group)
            certs.issue(_WEB, "www.example.org", "*.example.org", group=group)
            certs.issue(_MAIL, group=group)
            certs.issue(_UNSUBSCRIBED, group=group)
            web = certs.use(_WEB, service=_NGINX)
            assert certs.use(_WEB, service=_NGINX) == web
            assert certs.use(_WEB, service=_DOVECOT) == web
            assert web.fullchain == f"{_DATA}/{_WEB}/current/fullchain.pem"
            assert web.private_key == f"{_DATA}/{_WEB}/current/privkey.pem"
            certs.use(_MAIL, service=_NGINX)
            certs.use(_MAIL, service=_POSTFIX)

    add_deploy(state, configure)
    run_ops(state)
    return uploads


def test_context_installs_publication_before_queuing_renewal(
    installed: dict[str, str], host: Host
) -> None:
    """Install an ordered publisher and let dehydrated run without root."""
    assert installed["/etc/letsencrypt/domains.txt"].splitlines() == [
        "# Managed by mdinfra",
        f"{_WEB} www.example.org *.example.org",
        _MAIL,
        _UNSUBSCRIBED,
    ]
    assert "User=acmecert" in installed[f"{_SYSTEMD}/{_ACCOUNT}"]
    assert (
        f"Wants={_PUBLISH}"
        in installed[f"{_SYSTEMD}/{_ACCOUNT}.d/50-publish-certificates.conf"]
    )
    unit = installed[f"{_SYSTEMD}/{_PUBLISH}"]
    assert f"After={_ACCOUNT}" in unit
    assert f"ExecStart={_SCRIPT}" in unit
    assert installed[_SCRIPT].startswith("#!/bin/sh\n# Managed by mdinfra\n")
    assert "StateDirectory=mdinfra/certificates" in unit
    assert json.loads(installed[_SUBSCRIBERS]) == {
        _WEB: [_DOVECOT, _NGINX],
        _MAIL: [_NGINX, _POSTFIX],
    }
    commands = cast(FakeConnector, host.connector).executed_commands
    install_metadata = next(
        cmd for cmd in commands if cmd.endswith(f'mv -fT -- "$tmp" {_SUBSCRIBERS}')
    )
    assert 'chgrp acmecert "$tmp" && chmod 0644 "$tmp"' in install_metadata
    queue = commands.index(f"systemctl start --no-block {_ACCOUNT}")
    assert commands.index(f"chown acmecert:acmecert {_HOME}") < commands.index(
        install_metadata
    )
    assert next(i for i, cmd in enumerate(commands) if cmd.startswith("useradd ")) < (
        commands.index(install_metadata)
    )
    assert commands.index(install_metadata) < queue
    assert [cmd for cmd in commands if _SUBSCRIBERS in cmd] == [install_metadata]
    assert "/etc/letsencrypt/subscribers.json" not in installed
    assert all("/etc/mdinfra" not in cmd for cmd in commands)
    assert commands.index(f"chmod 755 {_SCRIPT}") < queue
    assert commands.index("systemctl daemon-reload") < queue


@pytest.mark.parametrize(
    ("user", "group", "mode", "matches", "changed"),
    [
        ("acmecert", "acmecert", "-rw-r--r--", True, False),
        ("acmecert", "acmecert", "-rw-r--r--", False, True),
        ("acmecert", "acmecert", "-rw-------", True, True),
        ("acmecert", "root", "-rw-r--r--", True, True),
        ("root", "acmecert", "-rw-r--r--", True, True),
        ("acmecert", "acmecert", "lrwxrwxrwx", True, True),
    ],
)
def test_inventory_writes_only_when_needed(
    state: State,
    host: Host,
    uploads: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    user: str,
    group: str,
    mode: str,
    matches: bool,
    changed: bool,
) -> None:
    """Keep a matching regular file, but replace changed files and links."""
    responses = cast(FakeConnector, host.connector).data["fake_responses"]
    monkeypatch.setitem(
        responses, _LOOK_UP_ACCOUNT, f"acmecert:x:999:999::{_HOME}:/usr/sbin/nologin"
    )
    monkeypatch.setitem(
        responses,
        f"! (test -e {_SUBSCRIBERS} ",
        f"user={user} group={group} mode={mode} "
        f"atime=1 mtime=1 ctime=1 size=3 '{_SUBSCRIBERS}'",
    )
    current = b"{}\n" if matches else b'{"example.org": ["nginx.service"]}\n'
    monkeypatch.setitem(
        responses,
        f"sha256sum < {_SUBSCRIBERS}",
        f"{sha256(current).hexdigest()}  -",
    )

    def configure() -> None:
        with _certificates(immediate=False) as certs:
            certs.issue(_WEB)

    add_deploy(state, configure)
    run_ops(state)
    assert (_SUBSCRIBERS in uploads) == changed
    if mode.startswith("l"):
        assert not any(
            f"sha256sum < {_SUBSCRIBERS}" in cmd
            for cmd in cast(FakeConnector, host.connector).executed_commands
        )


def test_inventory_replaces_a_symlink_without_writing_through_it(
    installed: dict[str, str], host: Host, tmp_path: Path
) -> None:
    """Replace a link in the account's home without changing its target."""
    target = tmp_path / "other-file"
    target.write_text("keep this file", encoding="utf-8")
    metadata = tmp_path / "subscribers.json"
    metadata.symlink_to(target)
    commands = cast(FakeConnector, host.connector).executed_commands
    write = next(
        cmd for cmd in commands if cmd.endswith(f'mv -fT -- "$tmp" {_SUBSCRIBERS}')
    )
    group = quote(getgrgid(getgid()).gr_name)
    local_write = write.replace(_SUBSCRIBERS, quote(str(metadata))).replace(
        "chgrp acmecert ", f"chgrp {group} "
    )
    run(  # nosec B603, B607
        ["sh", "-c", local_write],
        input=installed[_SUBSCRIBERS],
        text=True,
        check=True,
        timeout=5,
    )
    assert not metadata.is_symlink()
    assert metadata.stat().st_mode & 0o777 == 0o644
    assert metadata.read_text(encoding="utf-8") == installed[_SUBSCRIBERS]
    assert target.read_text(encoding="utf-8") == "keep this file"


def test_context_can_wait_for_the_timer(state: State, host: Host) -> None:
    """Install daily renewal without queuing an immediate run."""

    def configure() -> None:
        with _certificates(immediate=False) as certs:
            certs.issue(_WEB)
            certs.use(_WEB, service=_NGINX)

    add_deploy(state, configure)
    run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"systemctl start --no-block {_ACCOUNT}" not in commands
    assert "systemctl start acmecert.timer" in commands


@pytest.mark.parametrize("nested", [False, True])
def test_context_labels_publication_and_renewal_separately(
    state: State, host: Host, caplog: pytest.LogCaptureFixture, nested: bool
) -> None:
    """Keep the outer deploy label and schedule publication before renewal."""

    def configure() -> None:
        with _certificates() as certs:
            certs.issue(_WEB)
            certs.use(_WEB, service=_NGINX)

    if nested:
        add_deploy(state, deploy(name="configure_host")(configure), _if=lambda: False)
    else:
        add_deploy(state, configure)
    run_ops(state)

    headings = [msg for msg in caplog.messages if "Starting operation:" in msg]
    outer = "configure_host | " if nested else ""
    publish = f"{outer}certificates | Install the certificate publisher"
    renew = f"{outer}letsencrypt | Create the certificate renewal group"
    assert all("certificates | letsencrypt |" not in msg for msg in headings)
    publish_indices = [i for i, msg in enumerate(headings) if publish in msg]
    renewal_indices = [i for i, msg in enumerate(headings) if renew in msg]
    assert len(publish_indices) == len(renewal_indices) == 1
    assert publish_indices[0] < renewal_indices[0]
    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"systemctl start --no-block {_ACCOUNT}" in commands


def test_hosts_with_different_domains_share_the_queue_operation(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Keep one operation for hosts that issue different certificates."""
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (f"@fake/{name}", {**RESPONSES, "domain": name})
                for name in (_WEB, _MAIL)
            ],
            {"fake_delay": 0, "fake_delay_jitter": 0},
        )
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)

    def configure() -> None:
        with _certificates() as certs:
            certs.issue(current_host.data.domain)

    add_deploy(state, configure)
    run_ops(state)
    assert (
        sum(
            "Starting operation: letsencrypt | Queue certificate renewal" in message
            for message in caplog.messages
        )
        == 1
    )
    for host in inventory:
        commands = cast(FakeConnector, host.connector).executed_commands
        assert f"systemctl start --no-block {_ACCOUNT}" in commands


def test_context_rejects_ambiguous_or_unsafe_subscriptions(state: State) -> None:
    """Reject conflicting definitions and names that are not literal units."""
    certs = _certificates(immediate=False)
    with pytest.raises(RuntimeError, match="closed"):
        certs.issue(_WEB)

    def configure() -> None:
        with pytest.raises(RuntimeError, match="cancel"), certs:
            certs.issue(_WEB)
            with pytest.raises(ValueError, match="conflicting uses"):
                certs.issue(_WEB, "www.example.org")
            for name, alternatives in [("../escape", ()), (_WEB, ("bad\nname",))]:
                with pytest.raises(ValueError, match="DNS name"):
                    certs.issue(name, *alternatives)
            with pytest.raises(ValueError, match="group"):
                certs.issue(_MAIL, group="www:data")
            with pytest.raises(ValueError, match="service unit"):
                certs.use(_WEB, service="nginx*.service")
            with pytest.raises(ValueError, match="Declare"):
                certs.use(_MAIL, service=_NGINX)
            raise RuntimeError("cancel")

    add_deploy(state, configure)
    with pytest.raises(RuntimeError, match="closed"):
        certs.use(_WEB, service=_NGINX)


class Publisher:
    """Run the rendered publisher against test files and fake host commands."""

    def __init__(
        self, work: Path, installed: dict[str, str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Set up the source, state, and command stubs outside the real host."""
        self.source = work / "issued"
        self.state = work / "published"
        self.state.mkdir()
        self.log = work / "reloads"
        self.fail = work / "fail"
        self.script = work / "publish"
        source = "source=/var/lib/mdinfra/letsencrypt/certs\n"
        assert source in installed[_SCRIPT]
        self.script.write_text(
            installed[_SCRIPT].replace(source, f"source={self.source}\n"),
            encoding="utf-8",
        )
        runuser = work / "runuser"
        runuser.write_text(
            '#!/bin/sh\nset -eu\n[ "$1 $2 $3" = "-u acmecert --" ]\n'
            'shift 3\nexec "$@"\n',
            encoding="utf-8",
        )
        systemctl = work / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\nset -eu\n"
            'case "$1" in\n'
            "  show)\n"
            '    [ "$5" != postfix@main.service ] && echo active || echo inactive;;\n'
            "  reload)\n"
            '    [ -s "$STATE_DIRECTORY/example.org/current/fullchain.pem" ]\n'
            '    [ -s "$STATE_DIRECTORY/mail.example.org/current/fullchain.pem" ]\n'
            '    printf "%s\\n" "$3" >> "$RELOAD_LOG"\n'
            '    [ ! -e "$RELOAD_FAIL" ] || [ "$3" != dovecot.service ];;\n'
            "  *) exit 2;;\n"
            "esac\n",
            encoding="utf-8",
        )
        for script in (self.script, runuser, systemctl):
            script.chmod(0o755)
        monkeypatch.setenv("PATH", str(work), prepend=":")
        monkeypatch.setenv("STATE_DIRECTORY", str(self.state))
        monkeypatch.setenv("RELOAD_LOG", str(self.log))
        monkeypatch.setenv("RELOAD_FAIL", str(self.fail))

    def issue(self, name: str, serial: int) -> None:
        """Write a complete pair like the one dehydrated selects."""
        directory = self.source / name
        directory.mkdir(parents=True, exist_ok=True)
        for name, contents in (("fullchain", "chain"), ("privkey", "key")):
            target = directory / f"{name}-{serial}.pem"
            target.write_text(f"{contents} {serial}", encoding="utf-8")
            selected = directory / f"{name}.pem"
            selected.unlink(missing_ok=True)
            selected.symlink_to(target.name)

    def publish(self, *, check: bool = True) -> CompletedProcess[str]:
        """Run a publication and capture its exit status and output."""
        return run(  # nosec B603
            [str(self.script)], capture_output=True, text=True, check=check, timeout=5
        )

    @property
    def reloads(self) -> list[str]:
        """Return the services that received a reload attempt."""
        return self.log.read_text(encoding="utf-8").splitlines()


@pytest.fixture
def publisher(
    tmp_path: Path, installed: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> Publisher:
    """Use the same publisher that Pyinfra installs."""
    return Publisher(tmp_path, installed, monkeypatch)


def test_publish_a_host_certificate_without_subscribers(
    state: State,
    uploads: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Publish the host certificate and its renewals without queuing any reloads."""

    def configure() -> None:
        with _certificates() as certs:
            certs.issue(_UNSUBSCRIBED, group=getgrgid(getgid()).gr_name)

    add_deploy(state, configure)
    run_ops(state)
    publisher = Publisher(tmp_path, uploads, monkeypatch)
    current = publisher.state / _UNSUBSCRIBED / "current"
    for serial in (1, 2):
        publisher.issue(_UNSUBSCRIBED, serial)
        publisher.publish()
        assert (current / "fullchain.pem").read_text() == f"chain {serial}"
        assert (current / "privkey.pem").read_text() == f"key {serial}"
        assert not publisher.log.exists()
        assert list((publisher.state / ".pending").iterdir()) == []


def test_publish_only_changed_certificates_and_reload_only_subscribers(
    publisher: Publisher,
) -> None:
    """Select both files before reload and notify each active subscriber once."""
    publisher.publish()
    assert not publisher.log.exists()
    for name in (_WEB, _MAIL, _UNSUBSCRIBED):
        publisher.issue(name, 1)
    publisher.publish()
    assert publisher.reloads == [_DOVECOT, _NGINX]
    assert (publisher.state / _UNSUBSCRIBED / "current").is_symlink()

    current = publisher.state / _WEB / "current"
    first = current.readlink()
    assert S_IMODE(current.parent.stat().st_mode) == 0o2755
    assert S_IMODE(current.stat().st_mode) == 0o2755
    assert S_IMODE((current / "fullchain.pem").stat().st_mode) == 0o644
    assert S_IMODE((current / "privkey.pem").stat().st_mode) == 0o640
    publisher.publish()
    assert current.readlink() == first
    assert publisher.reloads == [_DOVECOT, _NGINX]

    publisher.issue(_MAIL, 2)
    publisher.publish()
    assert publisher.reloads == [_DOVECOT, _NGINX, _NGINX]
    assert current.readlink() == first
    assert (publisher.state / _MAIL / "current" / "privkey.pem").read_text() == "key 2"

    publisher.issue(_WEB, 2)
    (publisher.source / _WEB / "privkey.pem").unlink()
    publisher.publish()
    assert current.readlink() == first
    assert publisher.reloads == [_DOVECOT, _NGINX, _NGINX]
    publisher.issue(_WEB, 2)
    publisher.publish()
    assert current.readlink() != first
    assert (current / "fullchain.pem").read_text() == "chain 2"
    assert (current / "privkey.pem").read_text() == "key 2"
    assert publisher.reloads[-2:] == [_DOVECOT, _NGINX]


@pytest.mark.parametrize("issued_pair_ready", [True, False])
def test_publish_corrects_permissions_on_existing_slots(
    publisher: Publisher, issued_pair_ready: bool
) -> None:
    """Fix both published slots without switching slots or reloading services."""
    dest = publisher.state / _WEB
    current = dest / "current"
    publisher.issue(_MAIL, 1)
    for serial in (1, 2):
        publisher.issue(_WEB, serial)
        publisher.publish()
    selected = current.readlink()
    reloads = publisher.reloads
    slots = (dest / "slot-a", dest / "slot-b")
    dest.chmod(0o2750)
    for slot in slots:
        slot.chmod(0o2750)
        (slot / "fullchain.pem").chmod(0o640)
    if not issued_pair_ready:
        (publisher.source / _WEB / "privkey.pem").unlink()

    publisher.publish()

    assert current.readlink() == selected
    assert publisher.reloads == reloads
    assert S_IMODE(dest.stat().st_mode) == 0o2755
    for slot in slots:
        assert S_IMODE(slot.stat().st_mode) == 0o2755
        assert S_IMODE((slot / "fullchain.pem").stat().st_mode) == 0o644
        assert S_IMODE((slot / "privkey.pem").stat().st_mode) == 0o640


def test_failed_reload_is_retried_without_republishing(publisher: Publisher) -> None:
    """Keep failed notifications but do not repeat successful reloads."""
    publisher.issue(_WEB, 1)
    publisher.issue(_MAIL, 1)
    publisher.fail.touch()
    assert publisher.publish(check=False).returncode == 1
    current = publisher.state / _WEB / "current"
    first = current.readlink()
    assert publisher.reloads == [_DOVECOT, _NGINX]

    publisher.fail.unlink()
    publisher.publish()
    publisher.publish()
    assert publisher.reloads == [_DOVECOT, _NGINX, _DOVECOT]
    assert current.readlink() == first
