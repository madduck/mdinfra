"""Test Postfix roles against a fake Debian host."""

from collections.abc import Callable
from hashlib import sha1, sha256
from io import IOBase
from pathlib import Path
from subprocess import run  # nosec B404
from typing import Any, cast

import pytest
from pyinfra.api.command import StringCommand
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.connectors.util import CommandOutput
from pyinfra.context import host as current_host
from pyinfra.facts.apt import AptPackages
from pyinfra.facts.files import File, FileContents, Sha1File, Sha256File

from mdinfra.contexts.certificates import Certificate, Certificates
from mdinfra.deploys import postfix
from mdinfra.facts.sslcert import SHA1PublicKeyFingerprint
from tests.facts.test_sslcert import make_certificate

_MAIN = "/etc/postfix/main.cf"
_MASTER = "/etc/postfix/master.cf"
_PUBLISHER = "/usr/local/libexec/mdinfra/certificates/publish"
_PREVIOUS = (
    "if test -f /etc/postfix/main.cf && command -v postconf >/dev/null; "
    "then postconf -hx inet_interfaces; fi"
)
_CERT = "client.example.org"
_RELAY = "submission.example.org"
RESPONSES = {
    "fake_responses": {
        "uname -s": "Linux",
        "command -v useradd": "/usr/sbin/useradd",
        "hostname --fqdn": _CERT,
    },
}


@pytest.fixture
def uploaded(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Capture files sent to the fake host."""
    contents: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        connector: FakeConnector, src: str | IOBase, dest: str, **kwargs: Any
    ) -> bool:
        assert isinstance(src, IOBase)
        assert kwargs["_sudo"]
        src.seek(0)
        contents[dest] = src.read()
        src.seek(0)
        return original(connector, src, dest, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    return contents


@pytest.mark.parametrize(
    ("previous", "action", "installed"),
    [
        ("loopback-only", "reload", True),
        ("all", "restart", True),
        ("", "restart", False),
    ],
)
def test_client_uses_managed_tls_and_limits_listeners(
    state: State,
    host: Host,
    uploaded: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    previous: str,
    action: str,
    installed: bool,
) -> None:
    """Configure authenticated Submission and restart only for listener changes."""
    connector = cast(FakeConnector, host.connector)
    responses = connector.data["fake_responses"]
    monkeypatch.setitem(responses, _PREVIOUS, previous)
    if installed:
        monkeypatch.setitem(
            responses,
            AptPackages().command(),
            "postfix/stable,now 3.10 amd64 [installed]",
        )

    def configure() -> None:
        with Certificates(
            server="dns.example.org",
            zone="validation.example.org",
            tsig_key="dGVzdA==",
            immediate=False,
        ) as certs:
            certs.issue(_CERT)
            postfix.client(
                settings=postfix.SubmissionClient(postfix.Relay(_RELAY, 1587), _CERT),
                certificates=certs,
            )

    add_deploy(state, configure)
    run_ops(state)
    base = f"/var/lib/mdinfra/certificates/{_CERT}/current"
    assert [line for line in uploaded[_MAIN].splitlines() if line] == [
        "# Managed by mdinfra",
        "compatibility_level = 3.6",
        f"myhostname = {_CERT}",
        "mydestination = $myhostname, localhost.$mydomain, localhost",
        "inet_interfaces = loopback-only",
        "mynetworks_style = host",
        "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination",
        f"relayhost = [{_RELAY}]:1587",
        "smtp_tls_security_level = secure",
        "smtp_tls_secure_cert_match = nexthop",
        "smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt",
        f"smtp_tls_chain_files = {base}/privkey.pem, {base}/fullchain.pem",
        "smtp_tls_mandatory_protocols = TLSv1.3",
        "smtp_tls_mandatory_ciphers = high",
        "smtp_tls_loglevel = 1",
        "alias_maps = hash:/etc/aliases",
        "alias_database = hash:/etc/aliases",
        "biff = no",
        "append_dot_mydomain = no",
        "allow_percent_hack = no",
        "disable_vrfy_command = yes",
        "recipient_delimiter = +",
        "smtpd_helo_required = yes",
        "strict_rfc821_envelopes = yes",
    ]
    assert f"publish {_CERT} root postfix.service\n" in uploaded[_PUBLISHER]
    assert _MASTER not in uploaded
    commands = connector.executed_commands
    assert any(f"systemctl {action} postfix.service" in c for c in commands)
    assert "systemctl enable postfix.service" in commands
    assert any("debconf-set-selections" in c for c in commands) is not installed
    assert not any("exim" in c for c in commands)


@pytest.mark.parametrize(
    ("previous", "action"), [("loopback-only", "restart"), ("all", "reload")]
)
def test_client_merges_host_postfix_settings(
    state: State,
    host: Host,
    uploaded: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    previous: str,
    action: str,
) -> None:
    """Add or change settings and restart only when the listener value changes."""
    connector = cast(FakeConnector, host.connector)
    monkeypatch.setitem(connector.data["fake_responses"], _PREVIOUS, previous)
    host.data.postfix = {
        "inet_interfaces": "all",
        "smtp_tls_loglevel": "2",
        "smtpd_banner": "$myhostname ESMTP",
    }

    def configure() -> None:
        with Certificates(
            server="dns.example.org",
            zone="validation.example.org",
            tsig_key="dGVzdA==",
            immediate=False,
        ) as certs:
            certs.issue(_CERT)
            postfix.client(
                settings=postfix.SubmissionClient(postfix.Relay(_RELAY), _CERT),
                certificates=certs,
                postfix=current_host.data.get("postfix", {}),
            )

    add_deploy(state, configure)
    run_ops(state)
    lines = uploaded[_MAIN].splitlines()
    assert lines.count("inet_interfaces = all") == 1
    assert "inet_interfaces = loopback-only" not in lines
    assert lines.count("smtp_tls_loglevel = 2") == 1
    assert "smtp_tls_loglevel = 1" not in lines
    assert "smtpd_banner = $myhostname ESMTP" in lines
    assert f"relayhost = [{_RELAY}]:587" in lines
    assert any(
        f"systemctl {action} postfix.service" in cmd
        for cmd in connector.executed_commands
    )


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("relayhost", "other.example.org", "managed by the deploy"),
        ("smtp_tls_chain_files", "/etc/postfix/client.pem", "managed by the deploy"),
        ("canonical_maps", "", "managed by the deploy"),
        ("bad = name", "example.org", "Invalid main.cf entry"),
        (
            "smtpd_banner",
            "Hello\nrelayhost = other.example.org",
            "Invalid main.cf entry",
        ),
        (
            "smtpd_banner",
            "Hello\rrelayhost = other.example.org",
            "Invalid main.cf entry",
        ),
    ],
)
def test_client_rejects_managed_or_invalid_postfix_settings(
    state: State, key: str, value: str, message: str
) -> None:
    """Reject overrides that can bypass settings the deployment owns."""

    def configure() -> None:
        certs = Certificates(
            server="dns.example.org",
            zone="validation.example.org",
            tsig_key="dGVzdA==",
        )
        postfix.client(
            settings=postfix.SubmissionClient(postfix.Relay(_RELAY), _CERT),
            certificates=certs,
            postfix={key: value},
        )

    with pytest.raises(ValueError, match=message):
        add_deploy(state, configure)


@pytest.mark.parametrize(
    ("name", "port", "message"),
    [("example.org\nother", 587, "relay host"), ("example.org", 0, "relay port")],
)
def test_relay_validates_the_postfix_endpoint(
    name: str, port: int, message: str
) -> None:
    """Reject values that cannot describe a single relay endpoint."""
    with pytest.raises(ValueError, match=message):
        postfix.Relay(name, port)


_MAP = "/etc/postfix/relay_ccerts.hash"
_ROOT_MAP = "/etc/postfix/root-rewrite"
_RELAY_NODE = f"@fake/{_RELAY}"
_CLIENTS = [f"@fake/{name}.example.org" for name in ("build", "batch", "other", "alt")]


def _fact_command(
    fact: type[FileContents | File | Sha1File | Sha256File], path: str
) -> str:
    command: Callable[[str], StringCommand] = fact().command
    return str(command(path))


@pytest.fixture
def fleet() -> tuple[State, dict[str, postfix.SubmissionClient], dict[str, str]]:
    """Provide two target clients and clients with a different name or port."""
    relay = postfix.Relay(_RELAY)
    settings = {
        _CLIENTS[0]: postfix.SubmissionClient(relay, _CERT),
        _CLIENTS[1]: postfix.SubmissionClient(relay, _CERT),
        _CLIENTS[2]: postfix.SubmissionClient(
            postfix.Relay("other.example.org"), _CERT
        ),
        _CLIENTS[3]: postfix.SubmissionClient(postfix.Relay(_RELAY, 1587), _CERT),
    }
    path = Certificate.for_name(_CERT).fullchain
    hosts: list[tuple[str, dict[str, Any]]] = [(_RELAY_NODE, {})]
    pins: dict[str, str] = {}
    for name in _CLIENTS:
        pem, _ = make_certificate(_CERT)
        pin = SHA1PublicKeyFingerprint().process_data(pem.splitlines())
        assert pin is not None
        pins[name] = bytes.fromhex(pin).hex(":").upper()
        hosts.append(
            (name, {"fake_responses": {_fact_command(FileContents, path): pem}})
        )
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (hosts, {"fake_delay": 0, "fake_delay_jitter": 0})
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    return state, settings, pins


def _connector(state: State, name: str = _RELAY_NODE) -> FakeConnector:
    return cast(FakeConnector, state.inventory.get_host(name).connector)


@pytest.fixture
def compiled(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Capture the command and input that build the relay map."""
    staged: list[tuple[str, str]] = []
    original = FakeConnector.run_shell_command

    def command(
        connector: FakeConnector, command: Any, **kwargs: Any
    ) -> tuple[bool, CommandOutput]:
        if 'postmap "hash:' in str(command):
            assert kwargs["_sudo"]
            staged.append((str(command), kwargs["_stdin"]))
        return original(connector, command, **kwargs)

    monkeypatch.setattr(FakeConnector, "run_shell_command", command)
    return staged


@pytest.mark.parametrize("existing", ["missing", "matching", "uncompiled", "empty"])
def test_server_collects_only_the_clients_for_its_endpoint(
    fleet: tuple[State, dict[str, postfix.SubmissionClient], dict[str, str]],
    uploaded: dict[str, str],
    compiled: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
    existing: str,
) -> None:
    """Publish an authoritative pin map without writing site configuration."""
    state, clients, pins = fleet
    if existing == "empty":
        del clients[_CLIENTS[0]]
        del clients[_CLIENTS[1]]
    entries = "# Managed by mdinfra\n" + "".join(
        f"{pins[name]} {name}\n" for name in sorted(clients.keys() & set(_CLIENTS[:2]))
    )
    connector = _connector(state)
    responses = connector.data["fake_responses"]
    if existing in {"matching", "uncompiled"}:
        monkeypatch.setitem(
            responses,
            _fact_command(Sha256File, _MAP),
            f"{sha256(entries.encode()).hexdigest()}  -",
        )
    if existing == "matching":
        monkeypatch.setitem(
            responses,
            _fact_command(File, _MAP + ".db"),
            "user=root group=root mode=-rw-r--r-- "
            f"atime=1 mtime=1 ctime=1 size=8 '{_MAP}.db'",
        )

    def configure() -> None:
        if current_host.name == _RELAY_NODE:
            postfix.server(relay=postfix.Relay(_RELAY), clients=clients)

    add_deploy(state, configure)
    run_ops(state)
    read_certificate = _fact_command(
        FileContents, Certificate.for_name(_CERT).fullchain
    )
    for selected in _CLIENTS[:2]:
        assert (read_certificate in _connector(state, selected).executed_commands) == (
            existing != "empty"
        )
    for excluded in _CLIENTS[2:]:
        assert read_certificate not in _connector(state, excluded).executed_commands
    assert not uploaded
    assert "systemctl enable postfix.service" in connector.executed_commands
    assert (existing != "matching") == bool(compiled)
    if compiled:
        assert compiled[0][1] == entries
    assert any(
        "systemctl reload postfix.service" in c for c in connector.executed_commands
    ) == (existing != "matching")


def test_missing_client_aborts_before_map_publication(
    fleet: tuple[State, dict[str, postfix.SubmissionClient], dict[str, str]],
    compiled: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Do not replace the live allowlist with an incomplete snapshot."""
    state, clients, _ = fleet
    monkeypatch.delitem(
        _connector(state, _CLIENTS[0]).data["fake_responses"],
        _fact_command(FileContents, Certificate.for_name(_CERT).fullchain),
    )

    def configure() -> None:
        if current_host.name == _RELAY_NODE:
            postfix.server(relay=postfix.Relay(_RELAY), clients=clients)

    with pytest.raises(RuntimeError, match="build.example.org"):
        add_deploy(state, configure)
    assert compiled == []


def test_server_can_subscribe_its_tls_without_taking_over_the_map(
    state: State, uploaded: dict[str, str], compiled: list[tuple[str, str]]
) -> None:
    """Subscribe the site-managed service without touching its mail configuration."""

    def configure() -> None:
        with Certificates(
            server="dns.example.org",
            zone="validation.example.org",
            tsig_key="dGVzdA==",
            immediate=False,
        ) as certs:
            certs.issue(_RELAY)
            postfix.server(certificates=certs, certificate=_RELAY)

    add_deploy(state, configure)
    run_ops(state)
    assert f"publish {_RELAY} root postfix.service\n" in uploaded[_PUBLISHER]
    assert _MAIN not in uploaded
    assert _MASTER not in uploaded
    assert compiled == []


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"clients": {}}, "relay endpoint"),
        ({"certificate": _RELAY}, "Certificates context"),
    ],
)
def test_server_requires_the_inputs_for_optional_features(
    state: State, args: dict[str, Any], message: str
) -> None:
    """Do not select clients or publish TLS without explicit inputs."""

    def configure() -> None:
        postfix.server(**args)

    with pytest.raises(ValueError, match=message):
        add_deploy(state, configure)


def test_lookup_rejects_a_name_outside_managed_certificate_state() -> None:
    """Do not derive paths from an invalid primary name."""
    with pytest.raises(ValueError, match="DNS name"):
        Certificate.for_name("../escape")


def test_failed_compilation_preserves_the_live_map(
    fleet: tuple[State, dict[str, postfix.SubmissionClient], dict[str, str]],
    compiled: list[tuple[str, str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Compile in isolation before replacing the text or the database."""
    state, clients, _ = fleet

    def configure() -> None:
        if current_host.name == _RELAY_NODE:
            postfix.server(relay=postfix.Relay(_RELAY), clients=clients)

    add_deploy(state, configure)
    run_ops(state)
    script, entries = compiled[0]
    script = script.replace("/etc/postfix", str(tmp_path))
    source = tmp_path / Path(_MAP).name
    database = source.with_suffix(".hash.db")
    source.write_text("previous entries", encoding="utf-8")
    database.write_text("previous database", encoding="utf-8")
    postmap = tmp_path / "postmap"
    postmap.write_text(
        '#!/bin/sh\nset -eu\n[ "$#" -eq 1 ]\nfile="${1#hash:}"\n'
        'cat -- "$file" > "$file.db"\n[ ! -f "$FAIL_POSTMAP" ]\n',
        encoding="utf-8",
    )
    postmap.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")
    failure = tmp_path / "fail"
    monkeypatch.setenv("FAIL_POSTMAP", str(failure))
    failure.touch()
    assert (
        run(  # nosec B603
            ["/bin/sh", "-c", script], input=entries, text=True, check=False, timeout=5
        ).returncode
        != 0
    )
    assert source.read_text(encoding="utf-8") == "previous entries"
    assert database.read_text(encoding="utf-8") == "previous database"
    failure.unlink()
    run(  # nosec B603
        ["/bin/sh", "-c", script], input=entries, text=True, check=True, timeout=5
    )
    assert source.read_text(encoding="utf-8") == entries
    assert database.read_text(encoding="utf-8") == entries
    assert sorted(tmp_path.glob(".relay-ccerts.*")) == []


@pytest.mark.parametrize(
    ("same_text", "indexed"), [(False, True), (True, False), (True, True)]
)
def test_aliases_compile_only_when_needed(
    state: State,
    host: Host,
    uploaded: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    same_text: bool,
    indexed: bool,
) -> None:
    """Compile changed aliases or a missing index, then reload Postfix."""
    connector = cast(FakeConnector, host.connector)
    responses = connector.data["fake_responses"]
    path = "/etc/aliases"
    entries = "# Managed by mdinfra\npostmaster: root\nroot: support@example.org\n"
    for file, present in [(path, same_text), (path + ".db", indexed)]:
        if present:
            monkeypatch.setitem(
                responses,
                _fact_command(File, file),
                "user=root group=root mode=-rw-r--r-- atime=1 mtime=1 ctime=1 "
                f"size={len(entries)} '{file}'",
            )
    if same_text:
        digest = sha1(entries.encode(), usedforsecurity=False).hexdigest()
        monkeypatch.setitem(responses, _fact_command(Sha1File, path), f"{digest}  -")

    def configure() -> None:
        postfix.aliases(entries={"root": "support@example.org", "postmaster": "root"})

    add_deploy(state, configure)
    run_ops(state)
    if same_text:
        assert not uploaded
    else:
        assert uploaded == {path: entries}
    needs_build = not (same_text and indexed)
    commands = connector.executed_commands
    assert ("umask 022; newaliases" in commands) == needs_build
    reloads = [
        command for command in commands if "systemctl reload postfix.service" in command
    ]
    assert bool(reloads) == needs_build
    if reloads:
        assert commands.index("umask 022; newaliases") < commands.index(reloads[0])


@pytest.mark.parametrize("recipient", [None, "ops@example.org", "", "bad\naddress"])
def test_client_can_rewrite_root_mail(
    state: State,
    host: Host,
    uploaded: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    recipient: str | None,
) -> None:
    """Manage the root rewrite only when a mailbox address is supplied."""
    connector = cast(FakeConnector, host.connector)
    monkeypatch.setitem(
        connector.data["fake_responses"],
        _fact_command(File, _ROOT_MAP),
        "user=root group=root mode=-rw-r--r-- "
        f"atime=1 mtime=1 ctime=1 size=8 '{_ROOT_MAP}'",
    )

    def configure() -> None:
        with Certificates(
            server="dns.example.org",
            zone="validation.example.org",
            tsig_key="dGVzdA==",
            immediate=False,
        ) as certs:
            certs.issue(_CERT)
            postfix.client(
                settings=postfix.SubmissionClient(postfix.Relay(_RELAY), _CERT),
                certificates=certs,
                root_recipient=recipient,
            )

    if recipient in {"", "bad\naddress"}:
        with pytest.raises(ValueError, match="single mailbox"):
            add_deploy(state, configure)
    else:
        add_deploy(state, configure)
        run_ops(state)
        commands = connector.executed_commands
        if recipient is None:
            assert any(
                command.startswith("rm ") and _ROOT_MAP in command
                for command in commands
            )
            assert "canonical_maps" not in uploaded[_MAIN]
        else:
            assert uploaded[_ROOT_MAP] == f"# Managed by mdinfra\nroot {recipient}\n"
            assert f"canonical_maps = texthash:{_ROOT_MAP}\n" in uploaded[_MAIN]
            assert list(uploaded).index(_ROOT_MAP) < list(uploaded).index(_MAIN)
