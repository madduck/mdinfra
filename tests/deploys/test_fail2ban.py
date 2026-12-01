"""Test the Fail2Ban deployment and its command wrappers."""

import subprocess  # nosec B404
from pathlib import Path
from typing import Any, cast

import pytest
from jinja2 import Environment, select_autoescape
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.contexts.firewall import Firewall
from mdinfra.contexts.sudoers import Sudoers
from mdinfra.deploys import fail2ban
from mdinfra.nftables import POLICY_TOOL
from mdinfra.util import get_template_loader

_RESTORE = "/usr/local/libexec/mdinfra/fail2ban/restore-nftables"
_RELOAD_UNIT = "mdinfra-nftables-reload-fail2ban.service"
_ACTION = "/etc/fail2ban/action.d/nftables-common.local"
_JAILS = "/etc/fail2ban/jail.d"
_LOGGING = "/etc/fail2ban/fail2ban.d/50-mdinfra.conf"

RESPONSES = {
    "fake_responses": {
        f"{POLICY_TOOL} publish": "policy-applied",
        "uname -s": "Linux",
        "uname -n": "target.example.org",
    }
}


@pytest.mark.parametrize("full_flush", [False, True])
def test_installs_fail2ban(
    state: State, host: Host, monkeypatch: pytest.MonkeyPatch, full_flush: bool
) -> None:
    """Install the jails and register recovery and sudo policy with their owners."""
    uploaded: dict[str, str] = {}
    put_file = FakeConnector.put_file

    def upload(
        self: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploaded[remote_filename] = filename.getvalue()
        return put_file(self, filename, remote_filename, **kwargs)

    def configure() -> None:
        with (
            Sudoers() as sudoers,
            Firewall(
                {"table_name": "host_filter", "enforce_entire_ruleset": full_flush}
            ) as firewall,
        ):
            fail2ban.ensure(firewall=firewall, sudoers=sudoers)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    add_deploy(state, configure)
    run_ops(state)

    commands = cast(FakeConnector, host.connector).executed_commands
    install = next(
        cmd for cmd in commands if "apt-get" in cmd and " install fail2ban " in cmd
    )
    assert {"fail2ban", "nftables", "python3-systemd"} <= set(install.split())
    assert "groupadd -r f2badmin" in commands
    assert "chmod 755 /usr/local/bin/f2b" in commands
    sudo_policy = next(cmd for cmd in commands if cmd.startswith("set -eu\numask 077"))
    assert (
        'publish "$stage/fragments/01-fail2ban" "$managed/01-fail2ban" 440'
        in sudo_policy
    )
    assert "%f2badmin LOCALHOST = (root) NOPASSWD: FAIL2BAN_CLIENT" in sudo_policy
    action = uploaded[_ACTION]
    assert "table = blocklist\n" in action
    assert "blocktype = counter goto block_policy\n" in action
    assert "flags timeout" in action
    assert "create chain <table_family> <table> block_policy" in action
    assert "add rule <table_family> <table> block_policy drop" in action
    assert "<_nft_shutdown_table>" not in action
    assert "logtarget = SYSOUT\n" in uploaded[_LOGGING]
    for jail, threshold, window, duration in (
        ("sshd", 5, "1h", "1h"),
        ("recidive", 3, "3d", "30d"),
    ):
        config = uploaded[f"{_JAILS}/{jail}.conf"]
        assert f"[{jail}]\nenabled = true\nbackend = systemd\n" in config
        assert f"maxretry = {threshold}\n" in config
        assert f"findtime = {window}\n" in config
        assert f"bantime = {duration}\n" in config
        lines = config.splitlines()
        banaction = f'banaction = nftables[type=allports,comment="fail2ban::{jail}"]'
        assert banaction in lines
        assert 'action = %(banaction)s[bantime="%(bantime)s"]' in lines
    assert "filter = sshd[mode=aggressive]" in uploaded[f"{_JAILS}/sshd.conf"]
    scope = "full" if full_flush else "managed"
    assert (
        f"ExecStart={_RESTORE} {scope}\n"
        in uploaded[f"/etc/systemd/system/{_RELOAD_UNIT}"]
    )
    helper = uploaded["/etc/systemd/system/nftables.service"]
    assert "Before=fail2ban.service\n" in helper
    assert f"ExecReload={POLICY_TOOL} reload {_RELOAD_UNIT}\n" in helper
    assert f"chmod 755 {_RESTORE}" in commands
    assert "systemctl enable fail2ban.service" in commands
    assert "systemctl start fail2ban.service" in commands
    assert commands.index("/usr/bin/fail2ban-client reload --restart") > commands.index(
        f"chmod 644 {_JAILS}/sshd.conf"
    )
    assert commands.index(f"{POLICY_TOOL} publish") < commands.index(
        f"systemctl restart {_RELOAD_UNIT}"
    )


@pytest.fixture
def script_templates() -> Environment:
    """Load the packaged templates for the shell wrapper tests."""
    return Environment(loader=get_template_loader(), autoescape=select_autoescape())


def test_f2b_passes_arguments_to_sudo(
    tmp_path: Path, script_templates: Environment
) -> None:
    """Pass each argument intact and return the status of sudo."""
    script = script_templates.get_template("fail2ban/f2b.sh.j2").render()
    sudo = tmp_path / "sudo"
    sudo.write_text('#!/bin/sh\nprintf "<%s>\\n" "$@"\nexit 17\n', encoding="utf-8")
    sudo.chmod(0o755)
    result = subprocess.run(  # nosec B603
        ["/bin/sh", "-c", script, "f2b", "status", "one argument", "*"],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.stdout.splitlines() == [
        "</usr/bin/fail2ban-client>",
        "<status>",
        "<one argument>",
        "<*>",
    ]
    assert result.returncode == 17


@pytest.mark.parametrize(
    ("scope", "active", "expected"),
    [
        ("managed", True, "reload\n"),
        ("full", True, "reload\n--restart\n"),
        ("full", False, ""),
    ],
)
def test_recovery_reloads_the_right_scope(
    tmp_path: Path,
    script_templates: Environment,
    scope: str,
    active: bool,
    expected: str,
) -> None:
    """Rebuild jails only after a full flush and skip a stopped daemon."""
    script = script_templates.get_template("fail2ban/restore-nftables.sh.j2").render()
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(f"#!/bin/sh\nexit {0 if active else 3}\n", encoding="utf-8")
    systemctl.chmod(0o755)
    sleep = tmp_path / "sleep"
    sleep.write_text('#!/bin/sh\n: > "$READY"\n', encoding="utf-8")
    sleep.chmod(0o755)
    client = tmp_path / "fail2ban-client"
    client.write_text(
        '#!/bin/sh\n[ -e "$READY" ] || exit 1\n'
        '[ "$1" = ping ] || printf "%s\\n" "$@"\n',
        encoding="utf-8",
    )
    client.chmod(0o755)
    result = subprocess.run(  # nosec B603
        [
            "/bin/sh",
            "-c",
            script.replace("/usr/bin/fail2ban-client", str(client)),
            "restore",
            scope,
        ],
        env={"PATH": str(tmp_path), "READY": str(tmp_path / "ready")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.stdout == expected
    assert (tmp_path / "ready").exists() == active
    assert result.returncode == 0
