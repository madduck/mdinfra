"""Exercise the installed ban command without changing the host firewall."""

from __future__ import annotations

import json
import runpy
import subprocess  # nosec B404 -- tests replace the external command
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests import template_env


@pytest.fixture
def ban(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Callable[..., int], list[tuple[list[str], Any]]]:
    """Render ban and substitute a recorder for the nft executable."""
    script = tmp_path / "ban"
    script.write_text(
        template_env.get_template("blocklist/ban.py.j2").render(
            blocklist_table="blocklist",
            table_name="hostfw",
            nft_path="/test/nft",
            state_dir=str(tmp_path),
            policy_lock=str(tmp_path / "lock"),
        ),
        encoding="utf-8",
    )
    cli = runpy.run_path(str(script))
    calls: list[tuple[list[str], Any]] = []

    def nft(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((args, json.loads(kwargs["input"]) if "input" in kwargs else None))
        output = ""
        status = 0
        if args[1:] == ["--json", "--terse", "list", "sets", "inet"]:
            # A host firewall set or a Fail2Ban set cannot stand in for our sets.
            sets = [
                {"table": "hostfw", "name": "blocklist4"},
                {"table": "blocklist", "name": "addr-set-sshd"},
            ]
            if not (tmp_path / "baseline").exists():
                sets.extend(
                    {"table": "blocklist", "name": name}
                    for name in ("blocklist4", "blocklist6")
                )
            output = json.dumps({"nftables": [{"set": item} for item in sets]})
        elif args[1:3] == ["get", "element"]:
            status = int(args[5] != "blocklist6")
        elif "input" in kwargs and (tmp_path / "reject").exists():
            raise subprocess.CalledProcessError(
                1, args, stderr="nft rejected the batch\n"
            )
        return subprocess.CompletedProcess(args, status, output)

    def invoke(*args: str) -> int:
        monkeypatch.setattr(sys, "argv", [str(script), *args])
        monkeypatch.setattr(subprocess, "run", nft)
        monkeypatch.setattr(time, "time", lambda: 10_000.0)
        result: int = cli["main"]()
        return result

    return invoke, calls


def test_add_update_and_remove(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]], tmp_path: Path
) -> None:
    """Keep the typed address, timeout and entire comment in one batch."""
    invoke, calls = ban
    state = tmp_path / "entries.json"
    comment = 'Observed "scan"; test #1'
    assert (
        invoke("102.0.2.0/24", "timeout", "1h30m", "comment", comment, "2001:db8::1")
        == 0
    )
    assert calls[-1] == (
        ["/test/nft", "--json", "--file", "-"],
        {
            "nftables": [
                {
                    "flush": {
                        "set": {
                            "family": "inet",
                            "table": "blocklist",
                            "name": "blocklist4",
                        }
                    }
                },
                {
                    "add": {
                        "element": {
                            "family": "inet",
                            "table": "blocklist",
                            "name": "blocklist4",
                            "elem": [
                                {
                                    "elem": {
                                        "val": {
                                            "prefix": {"addr": "102.0.2.0", "len": 24}
                                        },
                                        "timeout": 5400,
                                        "comment": comment,
                                    }
                                }
                            ],
                        }
                    }
                },
                {
                    "flush": {
                        "set": {
                            "family": "inet",
                            "table": "blocklist",
                            "name": "blocklist6",
                        }
                    }
                },
                {
                    "add": {
                        "element": {
                            "family": "inet",
                            "table": "blocklist",
                            "name": "blocklist6",
                            "elem": [{"elem": {"val": "2001:db8::1"}}],
                        }
                    }
                },
            ]
        },
    )
    assert json.loads(state.read_text()) == {
        "102.0.2.0/24": [15_400, comment],
        "2001:db8::1/128": [None, None],
    }
    assert invoke("-b", "2001:db8:0::1", "timeout", "60") == 0
    assert json.loads(state.read_text())["2001:db8::1/128"] == [10_060, None]
    assert invoke("--unban", "102.0.2.0/24") == 0
    assert json.loads(state.read_text()) == {"2001:db8::1/128": [10_060, None]}


@pytest.mark.parametrize("mode", ["managed", "full"])
def test_restores_only_live_bans(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]],
    tmp_path: Path,
    mode: str,
) -> None:
    """Do not renew a ban's original timeout or restore expired entries."""
    invoke, calls = ban
    (tmp_path / "entries.json").write_text(
        json.dumps(
            {
                "102.0.2.1/32": [9_999, None],
                "102.0.2.2/32": [10_030, None],
                "2001:db8::/64": [None, "Keep"],
            }
        )
    )
    assert invoke("--restore", mode) == 0
    batch = calls[-1][1]["nftables"]
    assert batch[1]["add"]["element"]["elem"] == [
        {"elem": {"val": "102.0.2.2", "timeout": 30}}
    ]
    assert batch[3]["add"]["element"]["elem"] == [
        {
            "elem": {
                "val": {"prefix": {"addr": "2001:db8::", "len": 64}},
                "comment": "Keep",
            }
        }
    ]
    (tmp_path / "baseline").touch()
    calls.clear()
    assert invoke("--restore", mode) == 0
    assert len(calls) == 1 and calls[0][1] is None


def test_failed_update_keeps_saved_bans(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Do not save a new set of bans if nftables rejects it."""
    invoke, _ = ban
    assert invoke("102.0.2.1") == 0
    state = tmp_path / "entries.json"
    previous = state.read_text()
    (tmp_path / "reject").touch()
    assert invoke("102.0.2.2") == 1
    assert state.read_text() == previous
    assert "nft rejected the batch" in capsys.readouterr().err


def test_query_and_list(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Inspect both sets for the chosen family and list all four live sets."""
    invoke, calls = ban
    assert invoke("-q", "2001:db8::1") == 0
    assert capsys.readouterr().out.splitlines() == [
        "2001:db8::1/128 is not in allowlist",
        "2001:db8::1/128 is in blocklist",
    ]
    assert [args[4:8] for args, _ in calls[1:]] == [
        ["blocklist", "allowlist6", "{", "2001:db8::1"],
        ["blocklist", "blocklist6", "{", "2001:db8::1"],
    ]
    calls.clear()
    for flag, options in [("-l", ["--reversedns"]), ("-nl", [])]:
        assert invoke(flag) == 0
        assert [args[1:] for args, _ in calls] == [
            [*options, "list", "set", "inet", "blocklist", name]
            for name in ("allowlist4", "allowlist6", "blocklist4", "blocklist6")
        ]
        calls.clear()


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("102.0.2.1; flush ruleset",), "does not appear to be"),
        (("2001:db8::1%eth0",), "without a zone ID"),
        (("102.0.2.1", "comment"), "Give a value after comment"),
        (("102.0.2.1", "timeout", "0s"), "Invalid timeout"),
    ],
)
def test_rejects_bad_input_without_changes(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]],
    capsys: pytest.CaptureFixture[str],
    args: tuple[str, ...],
    message: str,
) -> None:
    """Reject invalid addresses and modifiers without issuing an nft batch."""
    invoke, calls = ban
    assert invoke(*args) == 1
    assert all(batch is None for _, batch in calls)
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("args", [(), ("-n", "102.0.2.1"), ("-l", "102.0.2.1")])
def test_reports_incorrect_usage(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]], args: tuple[str, ...]
) -> None:
    """Reject wrong mode arguments before calling nftables."""
    invoke, calls = ban
    with pytest.raises(SystemExit) as error:
        invoke(*args)
    assert error.value.code == 2
    assert calls == []


def test_reports_when_blocklist_is_not_loaded(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Do not save a ban when only Fail2Ban uses the dedicated table."""
    invoke, calls = ban
    (tmp_path / "baseline").touch()
    assert invoke("102.0.2.1") == 1
    assert capsys.readouterr().err == (
        "ban: The blocklist is not loaded. Apply the blocklist deploy.\n"
    )
    assert len(calls) == 1 and calls[0][1] is None


def test_unban_missing_address(
    ban: tuple[Callable[..., int], list[tuple[list[str], Any]]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Report an absent entry without failing the unban command."""
    invoke, _ = ban
    assert invoke("-u", "102.0.2.1") == 0
    assert capsys.readouterr().err == "102.0.2.1/32 is not blocklisted.\n"
