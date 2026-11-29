"""Behaviour tests for the libvirt templates, without root or live services."""

from __future__ import annotations

import os

# The tests execute trusted shell templates with fake system commands.
import subprocess  # nosec B404
from pathlib import Path
from shlex import quote

import pytest

from tests import template_env


@pytest.mark.parametrize(
    "value",
    [
        "ignore",
        "",
        "two words",
        "single' and double\" quotes",
        "$(exit 1)`exit 1`$HOME",
        30,
    ],
)
def test_guest_defaults_preserve_values(tmp_path: Path, value: str | int) -> None:
    """Source each value as literal shell text without command expansion."""
    path = tmp_path / "libvirt-guests.local"
    path.write_text(
        template_env.get_template("libvirt/libvirt-guests.local.j2").render(
            libvirt_guests_defaults={"ON_BOOT": value, "ON_SHUTDOWN": "shutdown"},
            shell_quote=quote,
        ),
        encoding="utf-8",
    )
    # Source only the temporary configuration rendered by this test.
    result = subprocess.run(  # nosec B603, B607
        [
            "sh",
            "-ec",
            '. "$1"; printf "%s\\n" "$ON_BOOT" "$ON_SHUTDOWN"',
            "sh",
            str(path),
        ],
        text=True,
        capture_output=True,
        check=True,
    )
    assert result.stdout == f"{value}\nshutdown\n"


def test_guest_defaults_can_be_empty() -> None:
    """An empty mapping produces no assignments."""
    rendered = template_env.get_template("libvirt/libvirt-guests.local.j2").render(
        libvirt_guests_defaults={}, shell_quote=quote
    )
    assert all(not line or line.startswith("#") for line in rendered.splitlines())


def test_firewall_delegates_forwarding() -> None:
    """The include uses the selected table and initial bridge interfaces."""
    rendered = template_env.get_template(
        "libvirt/integrate-with-libvirt.nft.j2"
    ).render(
        table_name="firewall",
        input_chain_name="incoming",
        bridge_interfaces=["virbr0", "virbr1"],
    )
    assert "table inet firewall {" in rendered
    assert 'elements = { "virbr0", "virbr1" }' in rendered
    assert "iifname @libvirt_ifaces accept" in rendered
    assert "oifname @libvirt_ifaces accept" in rendered
    assert "chain forward_pre" in rendered
    assert "chain incoming {" in rendered
    assert "chain input_new {" not in rendered


def test_firewall_starts_with_empty_set() -> None:
    """No machine-specific interfaces appear in the default set."""
    rendered = template_env.get_template(
        "libvirt/integrate-with-libvirt.nft.j2"
    ).render(
        table_name="filter",
        input_chain_name="input_new",
        bridge_interfaces=[],
    )
    assert "set libvirt_ifaces" in rendered
    assert "elements" not in rendered


@pytest.mark.parametrize(
    "operation,action", [("started", "add"), ("stopped", "delete")]
)
@pytest.mark.parametrize("xml_quote", ['"', "'"])
def test_network_hook_updates_set(
    tmp_path: Path, operation: str, action: str, xml_quote: str
) -> None:
    """The real shell hook extracts the bridge and updates the correct table."""
    result, calls = _run_hook(
        tmp_path,
        operation,
        f"<network><bridge name={xml_quote}virbr0{xml_quote}/></network>",
    )
    assert result.returncode == 0
    assert (
        calls == f'{action}\nelement\ninet\nfirewall\nlibvirt_ifaces\n{{ "virbr0" }}\n'
    )


@pytest.mark.parametrize(
    "operation,xml",
    [
        ("started", "<network/>"),
        ("started", '<bridge name="bad;name"/>'),
        ("started", '<bridge name=""/>'),
        ("prepare", '<bridge name="virbr0"/>'),
    ],
)
def test_network_hook_ignores_unsupported_input(
    tmp_path: Path, operation: str, xml: str
) -> None:
    """Missing or unsafe bridge names and unrelated events do not call nft."""
    result, calls = _run_hook(tmp_path, operation, xml)
    assert result.returncode == 0
    assert calls == ""


@pytest.mark.parametrize("operation", ["started", "stopped"])
def test_network_hook_tolerates_nft_failure(tmp_path: Path, operation: str) -> None:
    """A missing set or an existing element does not block libvirt."""
    result, calls = _run_hook(
        tmp_path,
        operation,
        '<bridge name="virbr0"/>',
        nft_exit=1,
    )
    assert result.returncode == 0
    assert "libvirt_ifaces" in calls


@pytest.mark.parametrize(
    "table_name",
    ["filter", "two words", "single' and double\" quotes", "$(exit 1)`exit 1`$HOME"],
)
def test_network_hook_quotes_table_name(tmp_path: Path, table_name: str) -> None:
    """Pass the table name to nft literally, without shell expansion."""
    result, calls = _run_hook(
        tmp_path, "started", '<bridge name="virbr0"/>', table_name=table_name
    )
    assert result.returncode == 0
    assert calls.splitlines() == [
        "add",
        "element",
        "inet",
        table_name,
        "libvirt_ifaces",
        '{ "virbr0" }',
    ]


def _run_hook(
    tmp_path: Path,
    operation: str,
    xml: str,
    nft_exit: int = 0,
    table_name: str = "firewall",
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Execute the rendered hook with fake nft and logger commands."""
    calls = tmp_path / "calls"
    calls.write_text("", encoding="utf-8")
    nft = tmp_path / "nft"
    nft.write_text(
        f'#!/bin/sh\nprintf "%s\\n" "$@" >> {quote(str(calls))}\nexit {nft_exit}\n',
        encoding="utf-8",
    )
    nft.chmod(0o755)
    logger = tmp_path / "logger"
    logger.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    logger.chmod(0o755)
    hook = tmp_path / "hook"
    hook.write_text(
        template_env.get_template("libvirt/integration-with-nft.sh.j2").render(
            table_name=table_name, shell_quote=quote
        ),
        encoding="utf-8",
    )
    # Execute the trusted script with fake nft and logger commands.
    result = subprocess.run(  # nosec B603, B607
        ["sh", str(hook), "test-network", operation, "begin", "-"],
        input=xml,
        text=True,
        capture_output=True,
        check=False,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
    )
    return result, calls.read_text(encoding="utf-8")


def test_dispatcher_preserves_arguments_and_stdin(tmp_path: Path) -> None:
    """run-parts receives intact arguments and passes XML to every helper."""
    parts = tmp_path / "network.d"
    parts.mkdir()
    for name in ("first", "second"):
        helper = parts / name
        helper.write_text('#!/bin/sh\nprintf "<%s>\\n" "$@"\ncat\n', encoding="utf-8")
        helper.chmod(0o755)
    dispatcher = tmp_path / "network"
    dispatcher.write_text(
        template_env.get_template("libvirt/libvirt-hook.sh.j2").render(
            hook_dir=quote(str(tmp_path))
        ),
        encoding="utf-8",
    )
    # Execute the trusted dispatcher with helpers created by this test.
    result = subprocess.run(  # nosec B603, B607
        ["sh", str(dispatcher), "a network", "started", "", "*"],
        input="<network/>\n",
        text=True,
        capture_output=True,
        check=True,
    )
    assert result.stdout == "<a network>\n<started>\n<>\n<*>\n<network/>\n" * 2


def test_dispatcher_without_parts_directory(tmp_path: Path) -> None:
    """A missing helper directory produces a diagnostic, not a failure."""
    dispatcher = tmp_path / "network"
    dispatcher.write_text(
        template_env.get_template("libvirt/libvirt-hook.sh.j2").render(
            hook_dir=quote(str(tmp_path))
        ),
        encoding="utf-8",
    )
    # Execute the trusted dispatcher in the temporary directory.
    result = subprocess.run(  # nosec B603, B607
        ["sh", str(dispatcher)],
        text=True,
        capture_output=True,
        check=True,
    )
    assert "nothing to do" in result.stderr


@pytest.mark.parametrize("enforce_entire_ruleset", [False, True])
def test_restoration_runs_after_nftables_without_blocking_it(
    enforce_entire_ruleset: bool,
) -> None:
    """Restore after nftables starts, restarts, or reloads, outside its start job."""
    drop_in = template_env.get_template("libvirt/run-before-libvirtd.conf.j2").render()
    unit = template_env.get_template(
        "libvirt/libvirt-nftables-restore.service.j2"
    ).render(
        enforce_entire_ruleset=enforce_entire_ruleset,
        restore_tool="/usr/local/libexec/mdinfra/libvirt/restore-nftables",
    )
    assert "Before=libvirtd.service" in drop_in
    assert "Wants=libvirt-nftables-restore.service" in drop_in
    assert "ExecStartPost" not in drop_in
    assert "Requires=nftables.service" in unit
    assert "After=nftables.service libvirtd.service virtnetworkd.service" in unit
    assert "PartOf=nftables.service" in unit
    assert "ReloadPropagatedFrom=nftables.service" in unit
    assert "Type=oneshot" in unit
    assert "RemainAfterExit=yes" in unit
    assert "ExecStart=/usr/local/libexec/mdinfra/libvirt/restore-nftables" in unit
    assert "ExecReload=/usr/local/libexec/mdinfra/libvirt/restore-nftables" in unit
    # Restarting a required daemon must not stop the restoration service itself.
    assert "Requires=libvirtd.service" not in unit
    assert "systemctl reload libvirtd.service" not in unit
    assert (
        "ExecStartPre=/bin/systemctl restart libvirtd.service" in unit
    ) is enforce_entire_ruleset
    assert (
        "ExecReload=/bin/systemctl restart libvirtd.service" in unit
    ) is enforce_entire_ruleset
    if enforce_entire_ruleset:
        assert unit.index("ExecStartPre=") < unit.index("ExecStart=")
        assert unit.index(
            "ExecReload=/bin/systemctl restart libvirtd.service"
        ) < unit.index("ExecReload=/usr/local/libexec/mdinfra/libvirt/restore-nftables")


@pytest.mark.parametrize("event", ["start", "reload"])
@pytest.mark.parametrize("enforce_entire_ruleset", [False, True])
@pytest.mark.parametrize("daemon_exit", [0, 1])
def test_recovery_commands_rebuild_tables_before_restoring_bridges(
    tmp_path: Path, event: str, enforce_entire_ruleset: bool, daemon_exit: int
) -> None:
    """Execute recovery with a fake daemon that rebuilds tables only on restart."""
    tables = tmp_path / "libvirt-tables"
    calls = tmp_path / "calls"
    if not enforce_entire_ruleset:
        tables.touch()
    daemon = tmp_path / "systemctl"
    daemon.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> {quote(str(calls))}\n'
        '[ "$1" = restart ] && [ "$2" = libvirtd.service ] || exit 2\n'
        f"[ {daemon_exit} -eq 0 ] || exit {daemon_exit}\n"
        f": > {quote(str(tables))}\n",
        encoding="utf-8",
    )
    daemon.chmod(0o755)
    restore = tmp_path / "restore"
    restore.write_text(
        "#!/bin/sh\nset -e\n"
        f"test -f {quote(str(tables))}\n"
        f"printf '%s\\n' 'restore bridges' >> {quote(str(calls))}\n",
        encoding="utf-8",
    )
    restore.chmod(0o755)
    unit = template_env.get_template(
        "libvirt/libvirt-nftables-restore.service.j2"
    ).render(
        enforce_entire_ruleset=enforce_entire_ruleset,
        restore_tool=quote(str(restore)),
    )
    keys = {"ExecStartPre", "ExecStart"} if event == "start" else {"ExecReload"}
    commands = [
        line.partition("=")[2].replace("/bin/systemctl", quote(str(daemon)))
        for line in unit.splitlines()
        if line.partition("=")[0] in keys
    ]
    # Execute only temporary commands, with systemd's stop-on-first-error order.
    result = subprocess.run(  # nosec B603, B607
        ["sh", "-ec", "\n".join(commands)],
        text=True,
        capture_output=True,
        check=False,
    )
    if enforce_entire_ruleset and daemon_exit:
        assert result.returncode == daemon_exit
        assert not tables.exists()
        assert calls.read_text(encoding="utf-8") == "restart libvirtd.service\n"
    else:
        assert result.returncode == 0, result.stderr
        assert tables.exists()
        assert calls.read_text(encoding="utf-8").splitlines() == [
            *(["restart libvirtd.service"] if enforce_entire_ruleset else []),
            "restore bridges",
        ]


@pytest.mark.parametrize("networks", [[], ["a network", r"back\slash"]])
def test_restoration_replays_active_networks(
    tmp_path: Path, networks: list[str]
) -> None:
    """Use live network XML and replay only the firewall helper, not all hooks."""
    result, calls = _run_restore(tmp_path, networks)
    assert result.returncode == 0, result.stderr
    assert calls.splitlines() == [
        "virsh <--connect> <network:///system> <--readonly> <net-list> <--name>",
        *(
            line
            for network in networks
            for line in (
                "virsh <--connect> <network:///system> <--readonly> "
                f"<net-dumpxml> <{network}>",
                f"hook <{network}> <started> <begin> <->",
                f'<network><name>{network}</name><bridge name="virbr0"/></network>',
            )
        ),
    ]


@pytest.mark.parametrize("failure", ["net-list", "net-dumpxml", "hook"])
def test_restoration_reports_failures(tmp_path: Path, failure: str) -> None:
    """Report query and helper failures instead of replaying empty network XML."""
    result, calls = _run_restore(tmp_path, ["a network"], failure)
    assert result.returncode != 0
    if failure != "hook":
        assert "hook" not in calls


def _run_restore(
    tmp_path: Path, networks: list[str], failure: str = ""
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run restoration with fake virsh and a recording firewall helper."""
    calls = tmp_path / "calls"
    calls.write_text("", encoding="utf-8")
    virsh = tmp_path / "virsh"
    network_lines = "".join(f"{name}\n" for name in networks) + "\n"
    virsh.write_text(
        "#!/bin/sh\n"
        "{ printf virsh; printf ' <%s>' \"$@\"; printf '\\n'; }"
        f" >> {quote(str(calls))}\n"
        f'[ "$4" != {quote(failure or "none")} ] || exit 1\n'
        'case "$4" in\n'
        f"  net-list) printf %s {quote(network_lines)} ;;\n"
        "  net-dumpxml) printf '<network><name>%s</name>"
        '<bridge name="virbr0"/></network>\\n\' "$5" ;;\n'
        "  *) exit 2 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    virsh.chmod(0o755)
    hook = tmp_path / "firewall-hook"
    hook.write_text(
        "#!/bin/sh\n"
        "{ printf hook; printf ' <%s>' \"$@\"; printf '\\n'; cat; }"
        f" >> {quote(str(calls))}\n"
        f"exit {1 if failure == 'hook' else 0}\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)
    restore = tmp_path / "restore"
    restore.write_text(
        template_env.get_template("libvirt/restore-nftables.sh.j2").render(
            nft_hook=quote(str(hook))
        ),
        encoding="utf-8",
    )
    # Run only the trusted script and fake commands in the temporary directory.
    result = subprocess.run(  # nosec B603, B607
        ["sh", str(restore)],
        text=True,
        capture_output=True,
        check=False,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
    )
    return result, calls.read_text(encoding="utf-8")
