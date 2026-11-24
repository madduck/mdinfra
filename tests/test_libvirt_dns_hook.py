"""Exercise the libvirt DNS hook without live networks or services."""

from __future__ import annotations

import os

# Run only the rendered hook and temporary test commands.
import subprocess  # nosec B404
import sys
from collections.abc import Callable
from pathlib import Path
from shlex import quote

import pytest

from tests import template_env

NETWORK = "guests.example.org"
BRIDGE = '<bridge name="virbr0"/>'
ADDRESS = '<ip address="192.0.2.1"/>'
DHCP_DNS = "192.0.2.53"
RULE_PREFIX = ".mdinfra-libvirt-"
SERVERS_FILE = ".mdinfra-libvirt.servers"


@pytest.fixture
def run_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Run the installed hook with stub DHCP and systemd commands."""
    config_dir = tmp_path / "dnsmasq.d"
    config_dir.mkdir()
    (config_dir / SERVERS_FILE).touch()
    hook = tmp_path / "forward-dns.py"
    hook.write_text(
        template_env.get_template("libvirt/forward-dns.py.j2").render(
            dnsmasq_dir=str(config_dir),
            dnsmasq_prefix=RULE_PREFIX,
            dnsmasq_servers=str(config_dir / SERVERS_FILE),
        ),
        encoding="utf-8",
    )
    for command in ("nmap", "systemctl"):
        stub = tmp_path / command
        stub.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> {quote(str(tmp_path / (command + ".log")))}\n'
            'if [ "${0##*/}" = nmap ]; then printf "%s" "$OFFER";\n'
            'else exit "$DNSMASQ_STATUS"; fi\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")

    def invoke(
        operation: str,
        xml: str = "",
        *,
        name: str = NETWORK,
        offer: str = "<nmaprun/>",
        dnsmasq_status: int = 0,
    ) -> None:
        subprocess.run(  # nosec B603
            [sys.executable, str(hook), name, operation, "begin", "-"],
            input=xml,
            text=True,
            env={**os.environ, "OFFER": offer, "DNSMASQ_STATUS": str(dnsmasq_status)},
            check=True,
        )

    return invoke


@pytest.fixture
def rule(tmp_path: Path) -> Path:
    """Return the path of the DNS rule for the test network."""
    return tmp_path / "dnsmasq.d" / f"{RULE_PREFIX}{NETWORK}.conf"


@pytest.mark.parametrize("mode", [None, "nat", "route", "open"])
def test_managed_network_lifecycle(
    run_hook: Callable[..., None], rule: Path, tmp_path: Path, mode: str | None
) -> None:
    """Write one zone rule and apply only changes to that rule."""
    forward = f'<forward mode="{mode}"/>' if mode else ""
    xml = f"<hookData><network>{forward}{BRIDGE}{ADDRESS}</network></hookData>"
    unrelated = rule.with_name("keep.conf")
    unrelated.write_text("# Keep this file\n", encoding="utf-8")
    servers = rule.with_name(SERVERS_FILE)
    run_hook("started", xml)
    assert rule.read_text(encoding="utf-8") == f"server=/{NETWORK}/192.0.2.1\n"
    assert servers.read_text(encoding="utf-8") == rule.read_text(encoding="utf-8")
    run_hook("started", xml)
    run_hook("stopped")
    assert not rule.exists()
    assert servers.read_text(encoding="utf-8") == ""
    run_hook("stopped")
    assert unrelated.read_text(encoding="utf-8") == "# Keep this file\n"
    assert not (tmp_path / "nmap.log").exists()
    assert (tmp_path / "systemctl.log").read_text(encoding="utf-8").splitlines() == [
        "is-active --quiet dnsmasq.service",
        "--no-block reload dnsmasq.service",
    ] * 2


def test_keeps_other_rules_and_leaves_inactive_dnsmasq_stopped(
    run_hook: Callable[..., None], rule: Path, tmp_path: Path
) -> None:
    """Removing one rule preserves other networks and does not start dnsmasq."""
    second = "other.example.org"
    xml = f"<network>{BRIDGE}{ADDRESS}</network>"
    for name in (NETWORK, second):
        run_hook("started", xml, name=name, dnsmasq_status=3)
    servers = rule.with_name(SERVERS_FILE)
    assert servers.read_text(encoding="utf-8").splitlines() == [
        f"server=/{NETWORK}/192.0.2.1",
        f"server=/{second}/192.0.2.1",
    ]
    run_hook("stopped", dnsmasq_status=3)
    assert servers.read_text(encoding="utf-8") == f"server=/{second}/192.0.2.1\n"
    assert (tmp_path / "systemctl.log").read_text(encoding="utf-8").splitlines() == [
        "is-active --quiet dnsmasq.service",
    ] * 3


def test_managed_ipv6_network(run_hook: Callable[..., None], rule: Path) -> None:
    """Use the IPv6 socket when the network has no IPv4 address."""
    run_hook(
        "started",
        f'<network>{BRIDGE}<ip family="ipv6" address="2001:db8::1"/></network>',
    )
    assert rule.read_text(encoding="utf-8") == f"server=/{NETWORK}/2001:db8::1\n"


@pytest.mark.parametrize(
    "network_options", ['<forward mode="bridge"/>', '<dns enable="no"/>', ""]
)
@pytest.mark.parametrize(
    "dns_option",
    [
        f'<elem key="Domain Name Server">{DHCP_DNS}</elem>',
        '<table key="Domain Name Server">'
        f"<elem>0.0.0.0</elem><elem>{DHCP_DNS}</elem><elem>192.0.2.54</elem></table>",
    ],
)
def test_uses_dhcp_on_network_bridge(
    run_hook: Callable[..., None],
    rule: Path,
    tmp_path: Path,
    network_options: str,
    dns_option: str,
) -> None:
    """Use DHCP option 6 on the guest bridge, not the DHCP server identifier."""
    address = ADDRESS if network_options else ""
    run_hook(
        "started",
        f"<network>{network_options}{BRIDGE}{address}</network>",
        offer=(
            '<nmaprun><prescript><script id="broadcast-dhcp-discover">'
            '<table><elem key="Interface">other0</elem>'
            '<elem key="Domain Name Server">192.0.2.45</elem></table>'
            '<table><elem key="Interface">virbr0</elem>'
            '<elem key="Server Identifier">192.0.2.2</elem>'
            f"{dns_option}"
            "</table></script></prescript></nmaprun>"
        ),
    )
    assert rule.read_text(encoding="utf-8") == f"server=/{NETWORK}/{DHCP_DNS}\n"
    assert (tmp_path / "nmap.log").read_text(encoding="utf-8").splitlines() == [
        "-n -e virbr0 --script broadcast-dhcp-discover "
        "--script-args broadcast-dhcp-discover.timeout=2s -oX -"
    ]


def test_no_dhcp_answer_clears_an_old_rule(
    run_hook: Callable[..., None], rule: Path
) -> None:
    """Leave no rule when the bridge does not supply a DNS address."""
    servers = rule.with_name(SERVERS_FILE)
    for path in (rule, servers):
        path.write_text(f"server=/{NETWORK}/{DHCP_DNS}\n", encoding="utf-8")
    run_hook("started", f"<network>{BRIDGE}</network>")
    assert not rule.exists()
    assert servers.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize(
    ("name", "operation", "xml"),
    [
        ("../outside", "started", f"<network>{BRIDGE}{ADDRESS}</network>"),
        ("bad/zone", "started", f"<network>{BRIDGE}{ADDRESS}</network>"),
        ("bad\nname", "started", f"<network>{BRIDGE}{ADDRESS}</network>"),
        ("bad-.org", "started", f"<network>{BRIDGE}{ADDRESS}</network>"),
        (NETWORK, "start", f"<network>{BRIDGE}{ADDRESS}</network>"),
        (NETWORK, "started", '<network><forward mode="hostdev"/></network>'),
        (NETWORK, "started", '<network><bridge name="bad/bridge"/></network>'),
        (NETWORK, "started", "<network"),
    ],
)
def test_ignores_unsupported_events(
    run_hook: Callable[..., None], tmp_path: Path, name: str, operation: str, xml: str
) -> None:
    """Do not publish a rule or run commands for unusable input."""
    run_hook(operation, xml, name=name)
    config_dir = tmp_path / "dnsmasq.d"
    assert list(config_dir.glob(f"{RULE_PREFIX}*.conf")) == []
    assert (config_dir / SERVERS_FILE).read_text(encoding="utf-8") == ""
    assert not (tmp_path / "nmap.log").exists()
    assert not (tmp_path / "systemctl.log").exists()


@pytest.mark.parametrize("boot", [False, True])
def test_dns_rules_survive_only_until_next_boot(tmp_path: Path, boot: bool) -> None:
    """Remove only generated rules and reset the list during boot cleanup."""
    dnsmasq_dir = "/etc/dnsmasq.d"
    config_dir = tmp_path / dnsmasq_dir.lstrip("/")
    config_dir.mkdir(parents=True)
    fragment = config_dir / f"{RULE_PREFIX}{NETWORK}.conf"
    fragment.write_text("rule\n", encoding="utf-8")
    servers = config_dir / SERVERS_FILE
    servers.write_text("rule\n", encoding="utf-8")
    unrelated = config_dir / "keep.conf"
    unrelated.touch()
    config = template_env.get_template("libvirt/dnsmasq-cleanup.conf.j2").render(
        dnsmasq_dir=dnsmasq_dir,
        dnsmasq_prefix=RULE_PREFIX,
        dnsmasq_servers=f"{dnsmasq_dir}/{SERVERS_FILE}",
    )
    # Use systemd's alternate root so cleanup cannot operate on host files.
    subprocess.run(  # nosec B603, B607
        [
            "systemd-tmpfiles",
            f"--root={tmp_path}",
            "--remove",
            "--create",
            *(["--boot"] if boot else []),
            "-",
        ],
        input=config,
        text=True,
        check=True,
    )
    assert fragment.exists() is not boot
    assert servers.read_text(encoding="utf-8") == ("" if boot else "rule\n")
    assert unrelated.exists()
