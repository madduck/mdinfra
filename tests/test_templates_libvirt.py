"""Behaviour tests for the libvirt templates, without root or live services."""

from __future__ import annotations

import os

# The tests execute trusted shell templates with fake system commands.
import subprocess  # nosec B404
from pathlib import Path
from shlex import quote

import pytest

from mdinfra.util import render_template


def test_firewall_delegates_forwarding() -> None:
    """The include uses the selected table and initial bridge interfaces."""
    rendered = render_template(
        "libvirt/integrate-with-libvirt.nft.j2",
        table_name="firewall",
        bridge_interfaces=["virbr0", "virbr1"],
    )
    assert "table inet firewall {" in rendered
    assert 'elements = { "virbr0", "virbr1" }' in rendered
    assert "iifname @libvirt_ifaces accept" in rendered
    assert "oifname @libvirt_ifaces accept" in rendered
    assert "chain forward_pre" in rendered


def test_firewall_starts_with_empty_set() -> None:
    """No machine-specific interfaces appear in the default set."""
    rendered = render_template(
        "libvirt/integrate-with-libvirt.nft.j2",
        table_name="filter",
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


def _run_hook(
    tmp_path: Path,
    operation: str,
    xml: str,
    nft_exit: int = 0,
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
        render_template(
            "libvirt/integration-with-nft.sh.j2", shell_table_name="firewall"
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
        render_template("libvirt/libvirt-hook.sh.j2", hook_dir=quote(str(tmp_path))),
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
        render_template("libvirt/libvirt-hook.sh.j2", hook_dir=quote(str(tmp_path))),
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
