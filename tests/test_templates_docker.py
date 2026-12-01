"""Run the Docker firewall templates with temporary Docker and nft commands."""

import os
import subprocess  # nosec B404 -- executes trusted templates against test fixtures
from pathlib import Path
from shlex import quote

import pytest

from mdinfra.nftables import NftablesConfig, bootstrap_files
from tests import template_env

_FLUSH = "flush set inet host_filter docker-ifaces"
_ADD = "add element inet host_filter docker-ifaces"
_INITIAL_ADD = f'{_ADD} {{ "dock-test.0", "br-0123456789ab" }}'


def test_docker_rules_only_delegate_bridge_traffic() -> None:
    """Accept bridge input and both directions of forwarding in the host table."""
    rendered = template_env.get_template("docker/integrate-with-docker.nft.j2").render(
        table_name="host_filter", input_chain_name="incoming"
    )
    assert rendered.count("table ") == 1
    assert "table inet host_filter {" in rendered
    assert "set docker-ifaces {\n    type ifname\n" in rendered
    assert "chain incoming {\n    iifname @docker-ifaces jump input_docker;" in rendered
    assert 'accept comment "Delegated to Docker table"' in rendered
    assert (
        "chain forward_pre {\n"
        "    iifname @docker-ifaces accept;\n"
        "    oifname @docker-ifaces accept;" in rendered
    )


@pytest.mark.parametrize("load_status", [0, 27])
def test_nftables_reload_queues_docker_recovery_after_success(
    tmp_path: Path, load_status: int
) -> None:
    """A failed nftables load does not queue a daemon restart."""
    _, policy, unit = bootstrap_files(NftablesConfig())
    nftables = template_env.get_template(unit.template).render(**unit.context)
    drop_in = template_env.get_template("docker/sync-wanted.conf.j2").render(
        full_flush=True
    )
    for name, body in (
        ("policy", f"printf 'policy %s\\n' \"$*\" >> calls\nexit {load_status}\n"),
        ("systemctl", "printf 'systemctl %s\\n' \"$*\" >> calls\n"),
    ):
        path = tmp_path / name
        path.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
        path.chmod(0o755)

    # systemd runs successive ExecReload commands only while they succeed.
    commands = [
        line.removeprefix("ExecReload=")
        .replace(policy.path, "./policy")
        .replace("/bin/systemctl", "./systemctl")
        for line in (nftables + drop_in).splitlines()
        if line.startswith("ExecReload=")
    ]
    reload = tmp_path / "reload"
    reload.write_text("#!/bin/sh\nset -e\n" + "\n".join(commands), encoding="utf-8")
    reload.chmod(0o755)

    assert _run(reload).returncode == load_status
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert calls == ["policy reload"] + (
        ["systemctl --no-block reload-or-restart docker-nftables-recover.service"]
        if load_status == 0
        else []
    )


@pytest.fixture
def sync_script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Render the helper and configure Docker and nft command stubs."""
    script = tmp_path / "sync-docker-nftables"
    template = template_env.get_template("docker/sync-nftables.sh.j2")
    script.write_text(
        template.render(
            table_name="host_filter", shell_quote=quote, lock_path=tmp_path / "lock"
        ),
        encoding="utf-8",
    )
    for name, body in {
        "docker": r"""
[ "$1" = --host=unix:///run/docker.sock ] || exit 21
shift
case "$*" in
    'network ls --filter driver=bridge --quiet --no-trunc')
        if [ -f events-delivered ]; then
            printf '%s\n' fedcba9876543210
        else
            printf '%s' "${NETWORKS:-}"
        fi ;;
    'network inspect --format {{index .Options "com.docker.network.bridge.name"}} '*)
        case "$5" in
            custom) printf '%s\n' "$BRIDGE_NAME" ;;
            failure) exit 22 ;;
        esac ;;
    'events --since '*' --filter type=network --filter event=create'\
' --filter event=destroy')
        test -f ready
        : > events-delivered
        printf '%s\n' event ;;
    *) exit 23 ;;
esac
""",
        "nft": r"""
case "$*" in
    'list set inet host_filter docker-ifaces') [ "${NO_SET:-}" != 1 ] ;;
    '-f -') cat >> transactions; exit "${NFT_EXIT:-0}" ;;
    *) exit 24 ;;
esac
""",
        "systemd-notify": '[ "$*" = --ready ] && touch ready\n',
    }.items():
        command = tmp_path / name
        command.write_text(f"#!/bin/sh\nset -eu\n{body}", encoding="utf-8")
        command.chmod(0o755)
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("NETWORKS", "custom\n0123456789abcdef\n")
    monkeypatch.setenv("BRIDGE_NAME", "dock-test.0")
    return script


def test_sync_replaces_the_set_in_one_transaction(sync_script: Path) -> None:
    """Use the configured bridge name and Docker's generated bridge name."""
    result = _run(sync_script)
    assert result.returncode == 0, result.stderr
    assert (sync_script.parent / "transactions").read_text(encoding="utf-8") == (
        f"{_FLUSH}\n{_INITIAL_ADD}\n"
    )


def test_sync_removes_stale_interfaces_when_no_bridges_remain(
    sync_script: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty Docker bridge list clears all previous members."""
    monkeypatch.setenv("NETWORKS", "")
    assert _run(sync_script).returncode == 0
    assert (sync_script.parent / "transactions").read_text(encoding="utf-8") == (
        f"{_FLUSH}\n"
    )


def test_sync_skips_baseline_without_a_docker_set(
    sync_script: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Do not query Docker or create the set in a baseline-only policy."""
    monkeypatch.setenv("NO_SET", "1")
    monkeypatch.setenv("NETWORKS", "failure\n")
    assert _run(sync_script).returncode == 0
    assert not (sync_script.parent / "transactions").exists()


@pytest.mark.parametrize(
    ("variable", "value", "status"),
    [("NETWORKS", "failure\n", 22), ("BRIDGE_NAME", 'bad"name', 1)],
)
def test_sync_leaves_live_set_unchanged_on_discovery_error(
    sync_script: Path,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
    status: int,
) -> None:
    """Do not submit a partial or unsafe membership update."""
    monkeypatch.setenv(variable, value)
    assert _run(sync_script).returncode == status
    assert not (sync_script.parent / "transactions").exists()


def test_sync_reports_nft_transaction_failure(
    sync_script: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pass the return code from nft to the service manager."""
    monkeypatch.setenv("NFT_EXIT", "42")
    assert _run(sync_script).returncode == 42


def test_watch_syncs_initially_and_after_a_network_event(sync_script: Path) -> None:
    """Signal readiness after the first sync and update the set on events."""
    result = _run(sync_script, "watch")
    assert result.returncode == 0, result.stderr
    assert (sync_script.parent / "ready").exists()
    updates = (sync_script.parent / "transactions").read_text(encoding="utf-8")
    assert updates.splitlines() == [
        _FLUSH,
        _INITIAL_ADD,
        _FLUSH,
        f'{_ADD} {{ "br-fedcba987654" }}',
    ]


def _run(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the rendered helper with the fake commands in its directory."""
    return subprocess.run(  # nosec B603
        [str(script), *args],
        cwd=script.parent,
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
