"""Test Postfix roles against a fake Debian host."""

from io import IOBase
from typing import Any, cast

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector
from pyinfra.facts.apt import AptPackages

from mdinfra.contexts.certificates import Certificates
from mdinfra.deploys import postfix

_MAIN = "/etc/postfix/main.cf"
_MASTER = "/etc/postfix/master.cf"
_PUBLISHER = "/usr/local/libexec/mdinfra-certificates/publish"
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
    main = uploaded[_MAIN]
    assert "inet_interfaces = loopback-only\n" in main
    assert f"myhostname = {_CERT}\n" in main
    assert f"relayhost = [{_RELAY}]:1587\n" in main
    assert "smtp_tls_security_level = secure\n" in main
    base = f"/var/lib/mdinfra-certificates/{_CERT}/current"
    assert f"smtp_tls_chain_files = {base}/privkey.pem, {base}/fullchain.pem\n" in main
    assert f"publish {_CERT} root postfix.service\n" in uploaded[_PUBLISHER]
    assert _MASTER not in uploaded
    commands = connector.executed_commands
    assert any(f"systemctl {action} postfix.service" in c for c in commands)
    assert "systemctl enable postfix.service" in commands
    assert any("debconf-set-selections" in c for c in commands) is not installed
    assert not any("exim" in c for c in commands)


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
