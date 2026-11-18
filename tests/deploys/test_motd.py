"""Tests for the login message and its executable hook."""

import subprocess  # nosec B404 -- executes a generated hook with fake tools
from hashlib import sha1
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pytest
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.inventory import Inventory
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.deploys import motd


def _deploy_motd(state: State) -> dict[str, str]:
    uploads: dict[str, str] = {}
    original = FakeConnector.put_file

    def upload(
        connector: FakeConnector, filename: Any, remote_filename: str, **kwargs: Any
    ) -> bool:
        uploads[remote_filename] = filename.getvalue()
        return original(connector, filename, remote_filename, **kwargs)

    with patch.object(FakeConnector, "put_file", upload):
        add_deploy(state, motd.ensure)
        run_ops(state)
    return uploads


def test_motd_installs_root_owned_hook_and_separate_cache(
    state: State, host: Host
) -> None:
    """Keep executable code under root ownership and cache data writable."""
    uploads = _deploy_motd(state)
    hook = "/etc/update-motd.d/50-mdinfra"
    assert uploads[hook].splitlines()[0] == "#!/bin/sh"
    assert "/var/cache/mdinfra/motd" in uploads[hook]
    assert uploads["/var/cache/mdinfra/motd"] == "upstream\n"
    commands = cast(FakeConnector, host.connector).executed_commands
    assert f"chmod 755 {hook}" in commands
    assert f"chown root:root {hook}" in commands
    assert "chown root:root /etc/update-motd.d" in commands
    assert "chown mdinfra:nogroup /var/cache/mdinfra" in commands


def test_motd_groups_hosts_with_different_messages(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Report one cache write even when each host renders a different message."""
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "motd.j2").write_text("Hello {{ host.name }}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    path = "/var/cache/mdinfra/motd"
    hosts = []
    for name in ("@fake/one", "@fake/two", "@fake/three", "@fake/four"):
        contents = f"Hello {name}\n".encode()
        checksum = sha1(contents, usedforsecurity=False).hexdigest()
        responses = {
            f"! (test -e {path} ": "user=mdinfra group=nogroup mode=-rw-r--r-- "
            f"atime=1 mtime=1 ctime=1 size={len(contents)} '{path}'",
            f"sha1sum {path}": f"{checksum}  {path}",
            f"sha1sum < {path}": f"{checksum}  -",
        }
        hosts.append((name, {"fake_responses": responses}))
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (hosts, {"fake_delay": 0, "fake_delay_jitter": 0})
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    add_deploy(state, motd.ensure)
    run_ops(state)

    headings = [
        message for message in caplog.messages if "Starting operation:" in message
    ]
    assert sum(" | Write " in heading for heading in headings) == 1
    assert sum(message.endswith("No changes") for message in caplog.messages) == 4
    assert not any(message.endswith("Skipped") for message in caplog.messages)


@pytest.mark.parametrize(
    ("uid", "can_drop_privileges", "expected"),
    [
        (0, False, ""),
        (0, True, "test message\n"),
        (1000, False, "test message\n"),
        (None, False, ""),
    ],
)
def test_motd_does_not_read_cache_as_root(
    state: State,
    tmp_path: Path,
    uid: int | None,
    can_drop_privileges: bool,
    expected: str,
) -> None:
    """Do not read the cache if the hook cannot identify or drop privileges."""
    cache = tmp_path / "motd"
    cache.write_text("test message\n", encoding="utf-8")
    fake_id = tmp_path / "id"
    fake_id.write_text(
        "#!/bin/sh\nexit 1\n" if uid is None else f"#!/bin/sh\necho {uid}\n",
        encoding="utf-8",
    )
    fake_setpriv = tmp_path / "setpriv"
    fake_setpriv.write_text(
        "#!/bin/sh\nexit 1\n"
        if not can_drop_privileges
        else "#!/bin/sh\nset -e\n"
        'expected="--reuid mdinfra --regid nogroup --clear-groups --"\n'
        '[ "$1 $2 $3 $4 $5 $6" = "$expected" ]\n'
        'shift 6\nexec "$@"\n',
        encoding="utf-8",
    )
    for path in (fake_id, fake_setpriv):
        path.chmod(0o755)
    hook = tmp_path / "hook"
    script = _deploy_motd(state)["/etc/update-motd.d/50-mdinfra"]
    hook.write_text(
        script.replace("/var/cache/mdinfra/motd", str(cache))
        .replace("/usr/bin/id", str(fake_id))
        .replace("/usr/bin/setpriv", str(fake_setpriv)),
        encoding="utf-8",
    )
    hook.chmod(0o755)
    result = subprocess.run(  # nosec B603
        [str(hook)], capture_output=True, text=True, check=True, timeout=5
    )
    assert result.stdout == expected
