"""Exercise the certificate inventory against local PEM files and links."""

import json
import os
import pwd
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from runpy import run_path
from subprocess import CompletedProcess, run  # nosec B404
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from tests import template_env

_WEB = "example.org"
_NAMES = ["example.org", "*.example.org", "2001:db8::1"]
_START = datetime(2026, 1, 1, 1, 2, 3, tzinfo=UTC)
_END = datetime(2026, 4, 1, 1, 2, 3, tzinfo=UTC)


def _certificate(cn: str | None, *, names: bool = False, end: datetime = _END) -> bytes:
    key = ed25519.Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(_START)
        .not_valid_after(end)
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(_NAMES[0]),
                    x509.DNSName(_NAMES[1]),
                    x509.IPAddress(ip_address(_NAMES[2])),
                ]
            ),
            critical=cn is None,
        )
    return builder.sign(key, algorithm=None).public_bytes(serialization.Encoding.PEM)


def _fingerprints(pem: bytes) -> dict[str, dict[str, str]]:
    certificate = x509.load_pem_x509_certificate(pem)
    public_key = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    algorithms = (
        hashes.MD5(),  # nosec B303
        hashes.SHA1(),  # nosec B303
        hashes.SHA256(),
        hashes.SHA512(),
    )
    certificates, public_keys = {}, {}
    for algorithm in algorithms:
        certificates[algorithm.name] = certificate.fingerprint(algorithm).hex()
        digest = hashes.Hash(algorithm)
        digest.update(public_key)
        public_keys[algorithm.name] = digest.finalize().hex()
    return {"certificate": certificates, "public_key": public_keys}


@pytest.fixture
def script(tmp_path: Path) -> Path:
    """Render the installed command for two temporary certificate stores."""
    script = tmp_path / "cert-info"
    script.write_text(
        template_env.get_template("letsencrypt/cert-info.py.j2").render(
            issued_dir=str(tmp_path / "issued"),
            published_dir=str(tmp_path / "published"),
            subscribers_path=str(tmp_path / "subscribers.json"),
        ),
        encoding="utf-8",
    )
    return script


def _run(script: Path) -> CompletedProcess[str]:
    # Exercise the regular-user path even when the test runner is root.
    runner = (
        "import os, runpy, sys; os.geteuid = lambda: 1000; "
        "runpy.run_path(sys.argv[1], run_name='__main__')"
    )
    return run(  # nosec B603
        [sys.executable, "-c", runner, str(script)],
        text=True,
        capture_output=True,
        timeout=5,
    )


def _list(script: Path) -> list[dict[str, Any]]:
    result = _run(script)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    entries: list[dict[str, Any]] = json.loads(result.stdout)
    return entries


def test_reports_issued_and_published_copies(script: Path) -> None:
    """Report the paths and fingerprints of the selected leaf in each store."""
    issued = script.parent / "issued" / _WEB
    issued.mkdir(parents=True)
    chain = _certificate("ca.example.org")
    leaf = _certificate(_WEB, names=True)
    for file, contents in (
        ("cert", leaf),
        ("chain", chain),
        ("fullchain", leaf + chain),
        ("privkey", b"not a key that the inventory needs to read"),
    ):
        archived = issued / f"{file}-1234.pem"
        archived.write_bytes(contents)
        (issued / f"{file}.pem").symlink_to(archived.name)

    pub = script.parent / "published" / _WEB
    active = pub / "slot-a"
    stale = pub / "slot-b"
    active.mkdir(parents=True)
    stale.mkdir()
    earlier = _END.replace(month=3)
    published_leaf = _certificate(_WEB, names=True, end=earlier)
    (active / "fullchain.pem").write_bytes(published_leaf)
    (active / "privkey.pem").touch()
    (stale / "fullchain.pem").write_bytes(leaf)
    current = pub / "current"
    current.symlink_to(active.name)
    subscribers = ["dovecot.service", "nginx.service"]
    (script.parent / "subscribers.json").write_text(
        json.dumps({_WEB: subscribers, "other.example.org": ["postfix.service"]}),
        encoding="utf-8",
    )

    assert _list(script) == [
        {
            "name": _WEB,
            "store": "issued",
            "subscribers": subscribers,
            "paths": {
                name: str(issued / f"{name}.pem")
                for name in ("cert", "chain", "fullchain", "privkey")
            },
            "cn": _WEB,
            "subject_alt_names": _NAMES,
            "not_before": _START.isoformat(),
            "not_after": _END.isoformat(),
            "fingerprints": _fingerprints(leaf),
        },
        {
            "name": _WEB,
            "store": "published",
            "subscribers": subscribers,
            "paths": {
                name: str(current / f"{name}.pem") for name in ("fullchain", "privkey")
            },
            "cn": _WEB,
            "subject_alt_names": _NAMES,
            "not_before": _START.isoformat(),
            "not_after": earlier.isoformat(),
            "fingerprints": _fingerprints(published_leaf),
        },
    ]


@pytest.mark.parametrize("deny_store", [True, False], ids=["store", "certificate"])
def test_skips_permission_denied(
    script: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    deny_store: bool,
) -> None:
    """List readable published certificates without warning about restricted ones."""
    issued = script.parent / "issued"
    published = script.parent / "published"
    visible = published / _WEB / "current" / "fullchain.pem"
    restricted = (
        issued / _WEB if deny_store else published / "a.example.org" / "current"
    ) / "fullchain.pem"
    leaf = _certificate(_WEB)
    for certificate in (visible, restricted):
        certificate.parent.mkdir(parents=True)
        certificate.write_bytes(leaf)
    subscribers = ["nginx.service"] if deny_store else []
    if deny_store:
        (script.parent / "subscribers.json").write_text(
            json.dumps({_WEB: subscribers}), encoding="utf-8"
        )

    iterdir = Path.iterdir
    read_bytes = Path.read_bytes

    def list_directory(path: Path) -> Iterator[Path]:
        if deny_store and path == issued:
            raise PermissionError(path)
        return iterdir(path)

    def read_certificate(path: Path) -> bytes:
        if path == restricted:
            raise PermissionError(path)
        return read_bytes(path)

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(Path, "iterdir", list_directory)
    monkeypatch.setattr(Path, "read_bytes", read_certificate)
    with pytest.raises(SystemExit) as result:
        run_path(str(script), run_name="__main__")

    assert result.value.code == 0
    output = capsys.readouterr()
    assert output.err == ""
    assert json.loads(output.out) == [
        {
            "name": _WEB,
            "store": "published",
            "subscribers": subscribers,
            "paths": {"fullchain": str(visible)},
            "cn": _WEB,
            "subject_alt_names": [],
            "not_before": _START.isoformat(),
            "not_after": _END.isoformat(),
            "fingerprints": _fingerprints(leaf),
        }
    ]


@pytest.mark.parametrize("contents", [json.dumps({_WEB: ["nginx.service"]}), "{"])
def test_root_reads_subscribers_with_acmecert_permissions(
    script: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    contents: str,
) -> None:
    """Use only acmecert's permissions to open the file, then restore root."""
    subscribers = script.parent / "subscribers.json"
    subscribers.write_text(contents, encoding="utf-8")
    issued = script.parent / "issued" / _WEB / "fullchain.pem"
    issued.parent.mkdir(parents=True)
    issued.write_bytes(_certificate(_WEB))
    identity: tuple[int, int, list[int]] = (0, 0, [0, 42])
    changes: list[tuple[int, int, list[int]]] = []
    account = pwd.struct_passwd(("acmecert", "x", 123, 456, "", "", ""))

    def set_uid(uid: int) -> None:
        nonlocal identity
        identity = (uid, identity[1], identity[2])
        changes.append(identity)

    def set_gid(gid: int) -> None:
        nonlocal identity
        assert identity[0] == 0
        identity = (identity[0], gid, identity[2])
        changes.append(identity)

    def set_groups(groups: list[int]) -> None:
        nonlocal identity
        assert identity[0] == 0
        identity = (identity[0], identity[1], groups)
        changes.append(identity)

    open_fd, read_bytes = os.open, Path.read_bytes

    def open_subscribers(path: Path, flags: int) -> int:
        assert path == subscribers
        assert identity == (123, 456, [])
        return open_fd(path, flags)

    def read_certificate(path: Path) -> bytes:
        assert path == issued
        assert identity == (0, 0, [0, 42])
        return read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", read_certificate)
    monkeypatch.setattr(pwd, "getpwnam", lambda name: {"acmecert": account}[name])
    monkeypatch.setattr(os, "geteuid", lambda: identity[0])
    monkeypatch.setattr(os, "getegid", lambda: identity[1])
    monkeypatch.setattr(os, "getgroups", lambda: identity[2])
    monkeypatch.setattr(os, "seteuid", set_uid)
    monkeypatch.setattr(os, "setegid", set_gid)
    monkeypatch.setattr(os, "setgroups", set_groups)
    monkeypatch.setattr(os, "open", open_subscribers)
    with pytest.raises(SystemExit) as result:
        run_path(str(script), run_name="__main__")

    assert changes == [
        (0, 0, []),
        (0, 456, []),
        (123, 456, []),
        (0, 456, []),
        (0, 0, []),
        (0, 0, [0, 42]),
    ]
    output = capsys.readouterr()
    if contents == "{":
        assert result.value.code == 1
        assert output.out == ""
        assert "Expecting property name" in output.err
    else:
        assert result.value.code == 0
        assert output.err == ""
        assert json.loads(output.out)[0]["subscribers"] == ["nginx.service"]


@pytest.mark.parametrize("symlink", [True, False], ids=["symlink", "fifo"])
def test_inventory_rejects_a_non_regular_subscribers_file(
    script: Path, symlink: bool
) -> None:
    """Do not read through links or wait on named pipes in the service home."""
    path = script.parent / "subscribers.json"
    if symlink:
        target = script.parent / "target"
        target.write_text("{}", encoding="utf-8")
        path.symlink_to(target)
    else:
        os.mkfifo(path)
    result = _run(script)
    assert result.returncode == 1
    assert result.stdout == ""
    assert str(path) in result.stderr


def test_handles_no_certificates(script: Path) -> None:
    """Print an empty array before issuance or publication."""
    root = script.parent / "issued"
    pending = root / _WEB
    pending.mkdir(parents=True)
    (root / "unrelated.txt").touch()
    (pending / "fullchain.pem").symlink_to("not-issued-yet.pem")
    assert _list(script) == []


def test_handles_missing_cn_and_alt_names(script: Path) -> None:
    """Report missing names as null or an empty array and sort by directory."""
    root = script.parent / "issued"
    for name, cn in (("z.example.org", "z.example.org"), ("a.example.org", None)):
        directory = root / name
        directory.mkdir(parents=True)
        (directory / "fullchain.pem").write_bytes(_certificate(cn, names=cn is None))
    assert [
        (entry["name"], entry["cn"], entry["subject_alt_names"])
        for entry in _list(script)
    ] == [
        ("a.example.org", None, _NAMES),
        ("z.example.org", "z.example.org", []),
    ]


def test_bad_certificate_reports_path(script: Path) -> None:
    """Fail without printing a partial JSON result for an invalid certificate."""
    path = script.parent / "issued" / _WEB / "fullchain.pem"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"not a PEM file")
    result = _run(script)
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"Invalid certificate in {path}.\n"
