"""Exercise the certificate inventory against local PEM files and links."""

import json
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
from cryptography.hazmat.primitives import serialization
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
    return run(  # nosec B603
        [sys.executable, str(script)], text=True, capture_output=True, timeout=5
    )


def _list(script: Path) -> list[dict[str, Any]]:
    result = _run(script)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    entries: list[dict[str, Any]] = json.loads(result.stdout)
    return entries


def test_reports_issued_and_published_copies(script: Path) -> None:
    """Read the selected leaf in each store and report stable file paths."""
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
    (active / "fullchain.pem").write_bytes(_certificate(_WEB, names=True, end=earlier))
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
    for certificate in (visible, restricted):
        certificate.parent.mkdir(parents=True)
        certificate.write_bytes(_certificate(_WEB))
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
        }
    ]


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
