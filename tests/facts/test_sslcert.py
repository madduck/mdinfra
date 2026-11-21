"""Tests for :mod:`mdinfra.facts.sslcert`."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.inventory import Inventory
from pyinfra.api.state import State
from pyinfra.context import ctx_host

from mdinfra.facts import sslcert
from mdinfra.facts.sslcert import (
    DEFAULT_HASH,
    FileCertificate,
    Fingerprint,
    MD5Fingerprint,
    PublicKeyFingerprint,
    SHA1Fingerprint,
    SHA1PublicKeyFingerprint,
    SHA256Fingerprint,
    SHA512Fingerprint,
    default_cert_path,
    fingerprint_fact,
    parse_fingerprint,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pyinfra.api.host import Host

HOSTNAME = "web-1.example.com"
HOST = f"@fake/{HOSTNAME}"
CERT_PATH = f"/etc/ssl/certs/{HOSTNAME}.pem"

#: The command ``FileContents`` runs to read ``CERT_PATH``.
READ_CERT = (
    f"( test -e {CERT_PATH} && cat {CERT_PATH} ) || echo __pyinfra_missing_{CERT_PATH}"
)


def make_certificate(
    common_name: str, *, key: rsa.RSAPrivateKey | None = None
) -> tuple[str, str]:
    """Build a self-signed certificate.

    Args:
        common_name: The subject common name to put into the certificate.
        key: Key to use. Generate one if omitted.

    Returns:
        The certificate in PEM form and its SHA-256 fingerprint as lowercase
        hex digits.
    """
    if key is None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(timestamp)
        .not_valid_after(timestamp)
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return pem, certificate.fingerprint(hashes.SHA256()).hex()


def fingerprint_with(pem: str, hash_algorithm: hashes.HashAlgorithm) -> str:
    """Return the fingerprint of a PEM certificate under `hash_algorithm`.

    Args:
        pem: The certificate in PEM form.
        hash_algorithm: The hash to fingerprint with.

    Returns:
        The fingerprint as lowercase hex digits.
    """
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    return certificate.fingerprint(hash_algorithm).hex()


@pytest.fixture(scope="module")
def certificate() -> tuple[str, str]:
    """Return a PEM certificate and its expected fingerprint."""
    return make_certificate(HOSTNAME)


@pytest.fixture
def state(certificate: tuple[str, str]) -> State:
    """Return a connected state whose fake host serves the certificate file."""
    pem, _ = certificate
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (
                    HOST,
                    {
                        "fake_responses": {
                            # ``default_cert_path`` asks ``Hostname`` for the
                            # FQDN, which runs ``hostname --fqdn``.
                            "hostname --fqdn": HOSTNAME,
                            READ_CERT: pem,
                        },
                        "fake_delay": 0,
                        "fake_delay_jitter": 0,
                    },
                )
            ],
            {},
        )
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    return state


@pytest.fixture
def host(state: State) -> Iterator[Host]:
    """Return the fake host, with its context active."""
    host = state.inventory.get_host(HOST)
    with ctx_host.use(host):
        yield host


def add_response(host: Host, matcher: str, response: Any) -> None:
    """Teach the fake connector to answer `matcher` with `response`.

    Args:
        host: The fake host whose responses to extend.
        matcher: The command substring to match.
        response: The canned response, as the fake connector understands it.
    """
    host.connector.data["fake_responses"][matcher] = response


def test_parse_fingerprint_of_a_certificate(certificate: tuple[str, str]) -> None:
    """The fingerprint is the SHA-256 digest of the certificate."""
    pem, fingerprint = certificate

    assert parse_fingerprint(pem.splitlines()) == fingerprint


def test_parse_fingerprint_returns_none_for_missing_file() -> None:
    """A missing file, reported as ``None``, has no fingerprint."""
    assert parse_fingerprint(None) is None


def test_parse_fingerprint_returns_none_without_a_certificate() -> None:
    """A file without a certificate block has no fingerprint."""
    assert parse_fingerprint(["not a certificate"]) is None


def test_parse_fingerprint_skips_a_private_key() -> None:
    """A private key in front of the certificate does not confuse the parser."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii")
    cert_pem, fingerprint = make_certificate("with-key.example.com")

    assert parse_fingerprint((key_pem + cert_pem).splitlines()) == fingerprint


def test_parse_fingerprint_takes_the_first_certificate() -> None:
    """A chain yields the fingerprint of its first certificate."""
    first, first_fingerprint = make_certificate("leaf.example.com")
    second, second_fingerprint = make_certificate("root.example.com")

    result = parse_fingerprint((first + second).splitlines())

    assert result == first_fingerprint
    assert result != second_fingerprint


def test_default_cert_path_uses_the_hostname(host: Host) -> None:
    """The default path is the certificate file named after the host."""
    assert default_cert_path() == CERT_PATH


def test_fingerprint_reads_the_default_path(
    state: State,
    host: Host,
    certificate: tuple[str, str],
) -> None:
    """Without arguments the host's own certificate is read."""
    _, fingerprint = certificate

    assert host.get_fact(Fingerprint) == fingerprint


def test_fingerprint_reads_the_path_it_is_given(state: State, host: Host) -> None:
    """An explicit path wins over the default."""
    pem, fingerprint = make_certificate("other.example.com")
    path = "/srv/other.pem"
    add_response(host, f"cat {path}", pem)

    result = host.get_fact(Fingerprint, path=path)

    assert result == fingerprint


def test_fingerprint_returns_none_when_file_is_missing(
    state: State, host: Host
) -> None:
    """A missing certificate file yields ``None``, not an error."""
    path = "/srv/missing.pem"
    # The shell command reports a missing file by printing this flag.
    add_response(host, f"cat {path}", f"__pyinfra_missing_{path}")

    assert host.get_fact(Fingerprint, path=path) is None


def test_module_re_exports_hashes() -> None:
    """Callers can import the hash primitives from this module."""
    assert sslcert.hashes is hashes


def test_parse_fingerprint_uses_the_given_hash(
    certificate: tuple[str, str],
) -> None:
    """A hash argument changes the digest, not the default."""
    pem, sha256 = certificate

    assert parse_fingerprint(pem.splitlines(), hashes.SHA512()) == (
        fingerprint_with(pem, hashes.SHA512())
    )
    assert parse_fingerprint(pem.splitlines()) == sha256


@pytest.mark.parametrize(
    ("fact", "algorithm"),
    [
        (PublicKeyFingerprint, hashes.SHA256()),
        (SHA1PublicKeyFingerprint, hashes.SHA1()),  # nosec B303
    ],
)
def test_public_key_fingerprint_survives_reissue(
    fact: type[PublicKeyFingerprint], algorithm: hashes.HashAlgorithm
) -> None:
    """Hash the encoded public key of the first certificate, not the certificate."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    first, first_digest = make_certificate("client.example.org", key=key)
    second, second_digest = make_certificate("client.example.org", key=key)
    issuer, _ = make_certificate("issuer.example.org")
    digest = hashes.Hash(algorithm)
    digest.update(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    expected = digest.finalize().hex()
    assert first_digest != second_digest
    assert fact().process_data((first + issuer).splitlines()) == expected
    assert fact().process_data(second.splitlines()) == expected
    assert fact().process_data(None) is None
    assert fact().process_data(["not a certificate"]) is None


def test_parse_fingerprint_defaults_to_sha256() -> None:
    """The default hash is SHA-256."""
    assert isinstance(DEFAULT_HASH, hashes.SHA256)


@pytest.mark.parametrize(
    "specialisation",
    [
        SHA256Fingerprint,
        SHA512Fingerprint,
        MD5Fingerprint,
        SHA1Fingerprint,
    ],
)
def test_fingerprint_specialisations_use_their_hash(
    specialisation: type[Fingerprint],
    certificate: tuple[str, str],
) -> None:
    """Each specialisation fingerprints with the hash in its name."""
    pem, _ = certificate

    result = specialisation().process_data(pem.splitlines())

    assert result == fingerprint_with(pem, specialisation.hash_algorithm)


def test_sha256_specialisation_matches_the_default(
    certificate: tuple[str, str],
) -> None:
    """The SHA-256 specialisation is the default under a clearer name."""
    pem, sha256 = certificate

    assert SHA256Fingerprint().process_data(pem.splitlines()) == sha256
    assert SHA256Fingerprint.hash_algorithm.name == Fingerprint.hash_algorithm.name


def test_fingerprint_fact_names_the_hash() -> None:
    """The factory names the subclass after the hash it uses."""
    assert fingerprint_fact(hashes.SHA512()).__name__ == "SHA512Fingerprint"


def test_fingerprint_fact_sanitises_the_hash_name() -> None:
    """The class name is a valid identifier even for hyphenated hashes."""
    assert fingerprint_fact(hashes.SHA3_256()).__name__ == "SHA3_256Fingerprint"


def test_fingerprint_fact_is_a_fingerprint() -> None:
    """The factory result is a :class:`Fingerprint` subclass."""
    assert issubclass(fingerprint_fact(hashes.SHA512()), Fingerprint)


def test_fingerprint_fact_reads_the_path_it_is_given(
    state: State,
    host: Host,
) -> None:
    """A factory-made fact can be fetched like any other fact."""
    pem, _ = make_certificate("sha512.example.com")
    path = "/srv/sha512.pem"
    add_response(host, f"cat {path}", pem)

    result = host.get_fact(fingerprint_fact(hashes.SHA512()), path=path)

    assert result == fingerprint_with(pem, hashes.SHA512())


def test_file_certificate_reads_the_default_path(
    state: State,
    host: Host,
    certificate: tuple[str, str],
) -> None:
    """``FileCertificate`` reads the default certificate path."""
    pem, _ = certificate

    assert host.get_fact(FileCertificate) == pem.splitlines()


def test_fingerprint_derives_from_file_certificate() -> None:
    """``Fingerprint`` is a short fact over ``FileCertificate``."""
    assert Fingerprint.fact is FileCertificate
