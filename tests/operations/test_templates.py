"""Exercise shared template writes without a policy context or deploy."""

from hashlib import sha1
from io import StringIO
from pathlib import Path
from typing import Any, cast

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.operations.files import with_managed_header, write_files
from mdinfra.util import ManagedFile

UNCHANGED = "/opt/example/unchanged"
FIRST = "/opt/example/first"
SECOND = "/opt/example/second"
_EXISTING = b"# Managed by mdinfra\nexisting content\n"
_CHECKSUM = sha1(_EXISTING, usedforsecurity=False).hexdigest()
RESPONSES = {
    "fake_responses": {
        f"! (test -e {UNCHANGED} ": (
            "user=root group=root mode=-rw-r--r-- atime=1 mtime=1 ctime=1 "
            f"size={len(_EXISTING)} '{UNCHANGED}'"
        ),
        f"sha1sum {UNCHANGED}": f"{_CHECKSUM}  {UNCHANGED}",
        f"sha1sum < {UNCHANGED}": f"{_CHECKSUM}  -",
    }
}


@pytest.mark.parametrize(
    ("text", "options", "expected"),
    [
        ("body\n", {}, "# Managed by mdinfra\nbody\n"),
        (
            "one\ntwo\nbody",
            {"insert_after_line": 2},
            "one\ntwo\n# Managed by mdinfra\nbody",
        ),
        ("first", {"insert_after_line": 1}, "first\n# Managed by mdinfra\n"),
        ("", {}, "# Managed by mdinfra\n"),
        ("# Managed by mdinfra\nbody", {}, "# Managed by mdinfra\nbody"),
        ("body", {"comment": None}, "body"),
        (
            "body",
            {"message": "Owned here", "comment": "<!-- {} -->"},
            "<!-- Owned here -->\nbody",
        ),
    ],
)
def test_managed_header(text: str, options: dict[str, Any], expected: str) -> None:
    """Use the requested message, comment syntax and position."""
    assert with_managed_header(text, **options) == expected


@pytest.mark.parametrize("first_succeeds", [True, False])
def test_write_files_compares_each_file_and_stops_after_failure(
    state: State,
    host: Host,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    first_succeeds: bool,
) -> None:
    """Leave matching files alone and never upload files after a failed write."""
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "existing.j2").write_text("existing content\n", encoding="utf-8")
    (templates / "new.j2").write_text(
        "{% if text %}\n  {% include 'part.j2' %}\n{% endif %}\n",
        encoding="utf-8",
    )
    (templates / "part.j2").write_text(
        "{{ host.name }}: {{ text }}\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    uploads: list[tuple[str, str, bool]] = []
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector, source: StringIO, destination: str, **kwargs: Any
    ) -> bool:
        uploads.append((destination, source.getvalue(), kwargs["_sudo"]))
        if destination == FIRST and not first_succeeds:
            return False
        return original(self, source, destination, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)
    managed = (
        ManagedFile(UNCHANGED, "existing.j2", {}, "0644", "root", "root"),
        ManagedFile(FIRST, "new.j2", {"text": "<one>&"}, "0640", "root", "adm"),
        ManagedFile(SECOND, "new.j2", {"text": "two"}, "0600", "root", "root"),
    )
    add_deploy(state, write_files, managed, trim=True, _sudo=True, _ignore_errors=True)
    run_ops(state)

    expected = [(FIRST, f"# Managed by mdinfra\n{host.name}: <one>&\n", True)]
    if first_succeeds:
        expected.append((SECOND, f"# Managed by mdinfra\n{host.name}: two\n", True))
    assert uploads == expected
    assert state.results[host].ignored_error_ops == (0 if first_succeeds else 1)
    commands = cast(FakeConnector, host.connector).executed_commands
    assert not any(cmd.startswith("mkdir ") for cmd in commands)
    assert (f"chown root:adm {FIRST}" in commands) is first_succeeds
    assert (f"chmod 600 {SECOND}" in commands) is first_succeeds
