"""Test the Let's Encrypt deploy and its installed scripts."""

from hashlib import sha256
from io import IOBase
from pathlib import Path
from subprocess import run  # nosec B404
from typing import Any, cast

import pytest
from pyinfra.api.command import StringCommand
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operation import add_op
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput

from mdinfra.deploys import letsencrypt

_LIBEXEC = "/usr/local/libexec/mdinfra/letsencrypt"
_CERT_INFO = "/usr/local/bin/cert-info"
_SYSTEMD = "/etc/systemd/system"
_CONFIG = "/etc/letsencrypt"
_HOOK = f"{_LIBEXEC}/dehydrated-hook"
_DNS_WRAPPER = f"{_LIBEXEC}/nsupdate-wrapper"
_CREDENTIALS = "/etc/dehydrated/env"
_DOMAINS_PATH = f"{_CONFIG}/domains.txt"
_HOME = "/var/lib/acmecert"
_STATE = "/var/lib/mdinfra/letsencrypt"
_LOG = "/var/log/mdinfra/letsencrypt"
_ACCOUNTS = f"{_STATE}/accounts"
_REGISTER = f"{_LIBEXEC}/dehydrated-wrapper --register --accept-terms"
_QUEUE_RENEWAL = "systemctl start --no-block acmecert.service"
_RENEWAL_STATUS = "systemctl show -p ActiveState --value acmecert.service || true"
_CHECK_FILES = (
    f"test -s {_STATE}/certs/www.example.org/fullchain.pem && "
    f"test -s {_STATE}/certs/www.example.org/privkey.pem && "
    f"test -s {_STATE}/certs/mail.example.org/fullchain.pem && "
    f"test -s {_STATE}/certs/mail.example.org/privkey.pem && echo ready || true"
)
_EXAMPLE_TSIG = "$(printf 'literal secret')"
_CREDENTIALS_TEXT = (
    "# Managed by mdinfra\n"
    "SERVER='102.0.2.53 53'\n"
    "ZONE=validation.example.org.\n"
    "TSIG_KEY='$(printf '\"'\"'literal secret'\"'\"')'\n"
    "HASH_ALGO=hmac-sha512\n"
)
RESPONSES = {
    "fake_responses": {
        "uname -s": "Linux",
        "command -v useradd": "/usr/sbin/useradd",
        "hostname --fqdn": "host.example.org",
    },
}


@pytest.fixture
def deployed_files(state: State, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Capture the files that the deploy sends to a fake host."""
    uploads: dict[str, str] = {}
    original_upload = FakeConnector.put_file
    original_run = FakeConnector.run_shell_command

    def upload(
        connector: FakeConnector, source: str | IOBase, dest: str, **kwargs: Any
    ) -> bool:
        assert dest not in (_CREDENTIALS, _HOOK)
        assert isinstance(source, IOBase)
        source.seek(0)
        uploads[dest] = source.read()
        source.seek(0)
        assert kwargs["_sudo"] is True
        return original_upload(connector, source, dest, **kwargs)

    def run_command(
        connector: FakeConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if kwargs.get("_stdin"):
            path = str(command).rsplit(" ", 1)[1]
            assert path in (_CREDENTIALS, _HOOK)
            uploads[path] = kwargs["_stdin"]
            assert kwargs["_sudo"] is True
            if path == _HOOK:
                assert _DNS_WRAPPER in uploads
                assert _CREDENTIALS in uploads
        if str(command) == _REGISTER:
            assert kwargs["_sudo"] is True
            assert kwargs["_sudo_user"] == "acmecert"
            assert "/etc/dehydrated/conf.d/mdinfra.sh" in uploads
            assert _DOMAINS_PATH in uploads
            assert _HOOK in uploads
            assert f"{_SYSTEMD}/acmecert.timer" not in uploads
        if str(command) == _QUEUE_RENEWAL:
            assert f"{_SYSTEMD}/acmecert.service" in uploads
            assert f"{_SYSTEMD}/acmecert.timer" not in uploads
        return original_run(connector, command, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    monkeypatch.setattr(FakeConnector, "run_shell_command", run_command)
    state.config.DIFF = True
    add_deploy(
        state,
        letsencrypt.ensure,
        server="102.0.2.53 53",
        zone="validation.example.org.",
        tsig_key=_EXAMPLE_TSIG,
        domains=[
            "mail.example.org",
            ["example.org", "www.example.org"],
            "git.example.org",
        ],
    )
    run_ops(state)
    return uploads


def test_deploy_installs_and_queues_the_service(
    host: Host, deployed_files: dict[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    """Install the service and queue renewal before installing the timer."""
    commands = cast(FakeConnector, host.connector).executed_commands
    assert any("groupadd" in cmd and "acmecert" in cmd for cmd in commands)
    assert (
        f"useradd -d {_HOME} -s /usr/sbin/nologin -g acmecert -r -M acmecert"
        in commands
    )
    assert f"chmod 2755 {_HOME}" in commands
    assert f"chown acmecert:acmecert {_HOME}" in commands
    assert f"chmod 700 {_STATE}" in commands
    assert f"chown acmecert:acmecert {_STATE}" in commands
    assert f"chown acmecert:acmecert {_LOG}" in commands
    assert f"chmod 755 {_LOG}" in commands
    for root in ("/var/lib/mdinfra", "/var/log/mdinfra", "/usr/local/libexec/mdinfra"):
        assert not any(cmd.endswith(f" {root}") for cmd in commands)
    assert any(
        "apt-get" in cmd
        and all(
            pkg in cmd
            for pkg in ("dehydrated", "bind9-dnsutils", "python3-cryptography")
        )
        for cmd in commands
    )
    wrapper = f"{_LIBEXEC}/dehydrated-wrapper"
    assert deployed_files[wrapper].startswith("#!/bin/sh\n# Managed by mdinfra\n")
    assert f"chmod 755 {wrapper}" in commands
    assert f"chown root:root {wrapper}" in commands
    assert deployed_files[_HOOK].startswith("#!/bin/bash\n# Managed by mdinfra\n")
    assert deployed_files[_DNS_WRAPPER].startswith("#!/bin/sh\n# Managed by mdinfra\n")
    for script in (_HOOK, _DNS_WRAPPER):
        assert f". {_CREDENTIALS}\n" in deployed_files[script]
    assert f"{_CONFIG}/env" not in deployed_files
    assert deployed_files[_CREDENTIALS] == _CREDENTIALS_TEXT
    info = deployed_files[_CERT_INFO]
    assert info.startswith("#!/usr/bin/python3\n# Managed by mdinfra\n")
    assert f'ISSUED = Path("{_STATE}/certs")' in info
    assert 'PUBLISHED = Path("/var/lib/mdinfra/certificates")' in info
    assert f'SUBSCRIBERS = Path("{_HOME}/subscribers.json")' in info
    assert all("subscribers.json" not in cmd for cmd in commands)
    assert f"chown root:root {_CERT_INFO}" in commands
    assert f"chmod 755 {_CERT_INFO}" in commands
    config = "/etc/dehydrated/conf.d/mdinfra.sh"
    assert "CONTACT_EMAIL=root@host.example.org" in deployed_files[config]
    assert f"BASEDIR={_STATE}" in deployed_files[config]
    assert 'ACCOUNTDIR="$BASEDIR/accounts"' in deployed_files[config]
    assert 'CERTDIR="$BASEDIR/certs"' in deployed_files[config]
    assert f'HOOK="{_LIBEXEC}/dehydrated-hook"' in deployed_files[config]
    assert f'LOGDIR="{_LOG}"' in deployed_files[f"{_LIBEXEC}/dehydrated-wrapper"]
    assert "CHALLENGETYPE=dns-01" in deployed_files[config]
    assert f"DOMAINS_TXT={_DOMAINS_PATH}" in deployed_files[config]
    assert f"chmod 644 {config}" in commands
    assert deployed_files[_DOMAINS_PATH] == (
        "# Managed by mdinfra\n"
        "mail.example.org\nexample.org www.example.org\ngit.example.org"
    )
    assert (
        commands.index(f"mkdir -p {_CONFIG}")
        < commands.index(f"chmod 644 {_DOMAINS_PATH}")
        < commands.index(f"chmod 644 {config}")
    )
    assert all("/etc/mdinfra" not in cmd for cmd in commands)
    assert f"chown root:root {_DOMAINS_PATH}" in commands
    service = deployed_files[f"{_SYSTEMD}/acmecert.service"]
    assert "User=acmecert" in service
    assert f"WorkingDirectory={_STATE}" in service
    assert f"ExecStart={_LIBEXEC}/dehydrated-wrapper --cron" in service
    timer = deployed_files[f"{_SYSTEMD}/acmecert.timer"]
    assert "OnCalendar=daily" in timer
    assert "RandomizedDelaySec=3h" in timer
    assert "WantedBy=timers.target" in timer
    loaded = commands.index("systemctl daemon-reload")
    queued = commands.index(_QUEUE_RENEWAL)
    assert commands.index(_REGISTER) < loaded < queued
    assert (
        queued
        < commands.index("systemctl daemon-reload", queued)
        < commands.index("systemctl start acmecert.timer")
    )
    assert queued < commands.index("systemctl enable acmecert.timer")
    assert any("chmod 0640" in cmd and "chgrp acmecert" in cmd for cmd in commands)
    assert any(
        "chmod 0755" in cmd and cmd.endswith(f'"$tmp" {_HOOK}') for cmd in commands
    )
    assert [
        path for path, text in deployed_files.items() if "literal secret" in text
    ] == [_CREDENTIALS]
    assert all("literal secret" not in cmd for cmd in commands)
    assert all(
        "literal secret" not in record.getMessage()
        for phase in ("setup", "call")
        for record in caplog.get_records(phase)
    )


def test_deploy_can_skip_the_immediate_renewal(state: State, host: Host) -> None:
    """Register the account and start the timer without queuing a renewal."""
    add_deploy(
        state,
        letsencrypt.ensure,
        server="102.0.2.53 53",
        zone="validation.example.org.",
        tsig_key=_EXAMPLE_TSIG,
        domains=["www.example.org"],
        immediate=False,
    )
    run_ops(state)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert _QUEUE_RENEWAL not in commands
    assert (
        commands.index(_REGISTER)
        < commands.index("systemctl daemon-reload")
        < commands.index("systemctl start acmecert.timer")
    )
    assert "systemctl enable acmecert.timer" in commands


@pytest.mark.parametrize(
    ("service_state", "changed", "ready", "has_domains", "queued"),
    [
        ("inactive", False, True, True, False),
        ("inactive", False, False, True, True),
        ("inactive", True, True, True, True),
        ("failed", False, True, True, True),
        ("activating", True, False, True, False),
        ("active", False, False, True, False),
        ("inactive", False, False, False, False),
    ],
)
def test_immediate_renewal_skips_when_there_is_no_work(
    state: State,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    service_state: str,
    changed: bool,
    ready: bool,
    has_domains: bool,
    queued: bool,
) -> None:
    """Queue only when a run is needed and the service is not already running."""
    connector = cast(FakeConnector, host.connector)
    responses = connector.data["fake_responses"]
    monkeypatch.setitem(responses, _RENEWAL_STATUS, service_state)
    monkeypatch.setitem(responses, _CHECK_FILES, "ready" if ready else "")
    original_run = FakeConnector.run_shell_command

    def run_command(
        connector: FakeConnector, command: str | StringCommand, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if str(command) == _CHECK_FILES:
            assert kwargs["_sudo"] is True
            assert kwargs["_sudo_user"] == "acmecert"
        if str(command) == _QUEUE_RENEWAL:
            assert kwargs["_sudo"] is True
            assert not kwargs.get("_sudo_user")
        return original_run(connector, command, **kwargs)

    monkeypatch.setattr(FakeConnector, "run_shell_command", run_command)
    domains: list[str | list[str]] = (
        ["www.example.org example.org", ["mail.example.org"]] if has_domains else []
    )
    add_op(
        state,
        letsencrypt._queue_renewal,
        domains=lambda: domains,
        prerequisites_changed=lambda: changed,
        _sudo=True,
    )
    run_ops(state)
    assert (_QUEUE_RENEWAL in connector.executed_commands) == queued
    assert any(msg.endswith("No changes") for msg in caplog.messages) != queued
    assert (_CHECK_FILES in connector.executed_commands) == (
        service_state == "inactive" and not changed and has_domains
    )


@pytest.mark.parametrize("mode", ["drwx------", "-rw-------"])
def test_deploy_skips_registration_only_for_a_directory(
    state: State, host: Host, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Skip registration when the accounts path is a directory, not a file."""
    connector = cast(FakeConnector, host.connector)
    monkeypatch.setitem(
        connector.data["fake_responses"],
        f"! (test -e {_ACCOUNTS} ",
        f"user=acmecert group=acmecert mode={mode} "
        f"atime=1 mtime=1 ctime=1 size=0 '{_ACCOUNTS}'",
    )
    add_deploy(
        state,
        letsencrypt.ensure,
        server="102.0.2.53 53",
        zone="validation.example.org.",
        tsig_key=_EXAMPLE_TSIG,
        domains=["www.example.org"],
    )
    run_ops(state)
    assert (_REGISTER in connector.executed_commands) == mode.startswith("-")
    assert "systemctl start acmecert.timer" in connector.executed_commands


@pytest.mark.parametrize(
    ("user", "group", "mode", "hash_algo", "changed"),
    [
        ("root", "acmecert", "-rw-r-----", "hmac-sha512", False),
        ("root", "acmecert", "-rw-r-----", "hmac-sha256", True),
        ("root", "acmecert", "-rw-r--r--", "hmac-sha512", True),
        ("root", "root", "-rw-r-----", "hmac-sha512", True),
        ("acmecert", "acmecert", "-rw-r-----", "hmac-sha512", True),
    ],
)
def test_deploy_preserves_matching_credentials(
    state: State,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    user: str,
    group: str,
    mode: str,
    hash_algo: str,
    changed: bool,
) -> None:
    """Replace the credential file only if its contents or permissions differ."""
    connector = cast(FakeConnector, host.connector)
    responses = connector.data["fake_responses"]
    monkeypatch.setitem(
        responses,
        f"! (test -e {_CREDENTIALS} ",
        f"user={user} group={group} mode={mode} "
        f"atime=1 mtime=1 ctime=1 size={len(_CREDENTIALS_TEXT)} '{_CREDENTIALS}'",
    )
    monkeypatch.setitem(
        responses,
        f"sha256sum < {_CREDENTIALS}",
        f"{sha256(_CREDENTIALS_TEXT.encode()).hexdigest()}  -",
    )
    add_deploy(
        state,
        letsencrypt.ensure,
        server="102.0.2.53 53",
        zone="validation.example.org.",
        tsig_key=_EXAMPLE_TSIG,
        domains=["www.example.org"],
        hash_algo=hash_algo,
        immediate=False,
    )
    run_ops(state)
    assert any("chmod 0640" in cmd for cmd in connector.executed_commands) == changed


def test_wrapper_uses_packaged_config(
    deployed_files: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pass the package configuration and all renewal arguments to dehydrated."""
    wrapper = tmp_path / "dehydrated-wrapper"
    wrapper.write_text(deployed_files[f"{_LIBEXEC}/{wrapper.name}"], encoding="utf-8")
    fake = tmp_path / "dehydrated"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")

    result = run(  # nosec B603
        [str(wrapper), "--cron"], capture_output=True, text=True, check=True, timeout=5
    )
    assert result.stdout.splitlines() == [
        "--config",
        "/etc/dehydrated/config",
        "--cron",
    ]


@pytest.fixture
def installed_hook(deployed_files: dict[str, str], tmp_path: Path) -> Path:
    """Install the rendered hook and its companion files in a temporary directory."""
    credentials = tmp_path / "credentials"
    credentials.write_text(deployed_files[_CREDENTIALS], encoding="utf-8")
    for path in (_HOOK, _DNS_WRAPPER):
        script = tmp_path / Path(path).name
        script.write_text(
            deployed_files[path].replace(_CREDENTIALS, str(credentials)),
            encoding="utf-8",
        )
        script.chmod(0o755)
    return tmp_path / "dehydrated-hook"


def test_hook_does_not_copy_issued_files(
    installed_hook: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Leave publication to the service rather than the unprivileged hook."""
    monkeypatch.setenv("HOME", str(tmp_path))
    files = [
        tmp_path / f"{name}.pem" for name in ("privkey", "cert", "fullchain", "chain")
    ]
    for file in files:
        file.touch()

    run(  # nosec B603
        [str(installed_hook), "deploy_cert", "example.org", *map(str, files), "1"],
        check=True,
        timeout=5,
    )
    assert not (tmp_path / "example.org").exists()


@pytest.mark.parametrize(
    ("hook", "operation"), [("deploy_challenge", "add"), ("clean_challenge", "delete")]
)
def test_dns_hook_updates_only_its_challenge_records(
    installed_hook: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hook: str,
    operation: str,
) -> None:
    """Send the literal TSIG key on stdin and use the delegated DNS records."""
    fake = tmp_path / "nsupdate"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\ncat\n', encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")

    result = run(  # nosec B603
        [
            str(installed_hook),
            hook,
            "www.example.org",
            "unused",
            "token-one",
            "mail.example.org",
            "unused",
            "token-two",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    update = f"update {operation}"
    assert result.stdout.splitlines() == [
        "-v",
        f"key hmac-sha512:validation.example.org. {_EXAMPLE_TSIG}",
        "server 102.0.2.53 53",
        "zone validation.example.org.",
        f'{update} www.example.org.validation.example.org. 120 IN TXT "token-one"',
        f'{update} mail.example.org.validation.example.org. 120 IN TXT "token-two"',
        "send",
    ]
