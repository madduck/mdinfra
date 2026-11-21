"""Facts about TLS certificates stored on a host."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from pyinfra.api.facts import FactBase, ShortFactBase
from pyinfra.context import host
from pyinfra.facts.files import FileContents

from .server import Hostname

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

__all__ = [
    "DEFAULT_CERT_PATH",
    "DEFAULT_HASH",
    "MD5Fingerprint",
    "SHA1Fingerprint",
    "SHA1PublicKeyFingerprint",
    "SHA256Fingerprint",
    "SHA512Fingerprint",
    "FileCertificate",
    "Fingerprint",
    "PublicKeyFingerprint",
    "default_cert_path",
    "fingerprint_fact",
    "hashes",
    "parse_fingerprint",
]

#: Where the host's own certificate lives: ``/etc/ssl/certs/{hostname}.pem``.
DEFAULT_CERT_PATH = "/etc/ssl/certs/{hostname}.pem"

#: The hash algorithm :func:`parse_fingerprint` and :class:`Fingerprint` use by
#: default. Re-exported from :mod:`cryptography.hazmat.primitives.hashes`, so
#: callers can build their own specialisations without importing cryptography.
DEFAULT_HASH: hashes.HashAlgorithm = hashes.SHA256()

_PEM_PATTERN = re.compile(
    rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----"
    rb".*?"
    rb"-----END (?:TRUSTED )?CERTIFICATE-----",
    re.DOTALL,
)


def default_cert_path() -> str:
    """Return the default certificate path for the host being gathered.

    The path is ``/etc/ssl/certs/{hostname}.pem``, where ``hostname`` is the
    FQDN hostname of the target host. The hostname is resolved from the host the
    current deployment works on, even when this runs on the controller.

    Returns:
        An absolute path.
    """
    return DEFAULT_CERT_PATH.format(hostname=host.get_fact(Hostname, fqdn=True))


def _pem_certificate(lines: Iterable[str]) -> bytes | None:
    """Return the first PEM certificate block in `lines`.

    The file may hold private keys, parameters, or several certificates in a
    chain, so the certificate blocks are fenced before parsing and only the
    first one is returned.

    Args:
        lines: The lines of a PEM file.

    Returns:
        The first certificate block as ``bytes``, or ``None`` if there is none.
    """
    text = "".join(f"{line}\n" for line in lines)
    blocks = _PEM_PATTERN.findall(text.encode())
    return blocks[0] if blocks else None


def parse_fingerprint(
    lines: Iterable[str] | None,
    hash_algorithm: hashes.HashAlgorithm = DEFAULT_HASH,
) -> str | None:
    """Return the fingerprint of the first certificate in `lines`.

    Args:
        lines: The lines of a PEM file, as :class:`FileContents` returns them.
        hash_algorithm: The hash to fingerprint the certificate with.
            Defaults to SHA-256, see :data:`DEFAULT_HASH`.

    Returns:
        The fingerprint as lowercase hex digits, without the colons that
        ``openssl x509 -fingerprint`` prints, or ``None`` if `lines` is
        ``None`` or holds no certificate.
    """
    if lines is None:
        return None
    block = _pem_certificate(lines)
    if block is None:
        return None
    certificate = x509.load_pem_x509_certificate(block)
    return certificate.fingerprint(hash_algorithm).hex()


class FileCertificate(FactBase[list[str] | None]):
    """Return the contents of a TLS certificate file as a list of lines.

    This is :class:`FileContents` with a default path: when no `path` is given,
    the host's own certificate at ``/etc/ssl/certs/{hostname}.pem`` is read,
    where ``hostname`` is the FQDN hostname of the target host. The contents are
    passed on unchanged, so :class:`Fingerprint` can derive from them.

    Args:
        path: Path to the certificate file. Defaults to the host's own
            certificate, see :func:`default_cert_path`.

    Yields:
        The lines of the file, or ``None`` if the file does not exist.
    """

    def __init__(self) -> None:
        """Set up the delegate that reads and parses the file."""
        self._contents = FileContents()

    def command(self, path: str | None = None) -> str:
        """Return the shell command that reads the certificate file.

        Args:
            path: Path to the certificate file. Defaults to the host's own
                certificate, see :func:`default_cert_path`.

        Returns:
            A shell command that prints the file, or a missing-file flag.
        """
        resolved = path if path is not None else default_cert_path()
        command: Callable[[str], str] = self._contents.command
        return command(resolved)

    def process(self, output: list[str]) -> list[str] | None:
        """Return the file contents, or ``None`` if the file does not exist.

        Args:
            output: The lines the command printed.

        Returns:
            The lines of the file, or ``None``.
        """
        # Pyinfra 3.10 does not annotate this delegate's return value.
        process: Callable[[list[str]], list[str] | None] = self._contents.process
        return process(output)


class Fingerprint(ShortFactBase[str | None]):
    """Return the fingerprint of a TLS certificate on the host.

    The certificate is read by :class:`FileCertificate`, so the result is cached
    per path like any other fact. The fingerprint is the lowercase hex digest
    without colons, for example ``f916beba2e228fda…``. If the file holds more
    than one certificate, it is that of the first one.

    The hash algorithm is the class attribute :attr:`hash_algorithm`; by
    default it is SHA-256. To fingerprint with another hash, use
    :func:`fingerprint_fact` or one of the ready-made specialisations such as
    :class:`SHA512Fingerprint`.

    Args:
        path: Path to the certificate file. Defaults to the host's own
            certificate, see :func:`default_cert_path`.

    Yields:
        The fingerprint, or ``None`` if the file is missing or holds no
        certificate.
    """

    fact = FileCertificate

    #: The hash to fingerprint with. Override in a subclass, see
    #: :func:`fingerprint_fact`.
    hash_algorithm: hashes.HashAlgorithm = DEFAULT_HASH

    def process_data(self, data: list[str] | None) -> str | None:
        """Extract the fingerprint from the certificate file contents.

        Args:
            data: The lines that :class:`FileCertificate` returned, or ``None``
                if the file does not exist.

        Returns:
            The fingerprint, or ``None``.
        """
        return parse_fingerprint(data, self.hash_algorithm)


class PublicKeyFingerprint(Fingerprint):
    """Hash the first certificate's public key instead of the whole certificate.

    Hash the DER encoding of SubjectPublicKeyInfo. The result stays the same
    across certificate renewals that keep the key. The default is SHA-256.
    """

    def process_data(self, data: list[str] | None) -> str | None:
        """Return the key fingerprint as lowercase hex, or None without a certificate.

        Args:
            data: Lines from the certificate file, or None if it is missing.
        """
        block = _pem_certificate(data or ())
        if block is None:
            return None
        certificate = x509.load_pem_x509_certificate(block)
        der = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        digest = hashes.Hash(self.hash_algorithm)
        digest.update(der)
        return digest.finalize().hex()


class SHA1PublicKeyFingerprint(PublicKeyFingerprint):
    """Match a peer configured to use SHA-1 public-key pins."""

    # The peer chooses the digest for identifying known keys, not signing them.
    hash_algorithm = hashes.SHA1()  # nosec B303


def _hash_name(hash_algorithm: hashes.HashAlgorithm) -> str:
    """Return an identifier-safe, uppercase name for `hash_algorithm`.

    ``hashes.HashAlgorithm.name`` is lowercase and may hold a hyphen, as in
    ``sha3-256``. The name is folded to uppercase and each character that
    cannot appear in a Python identifier becomes an underscore, so the factory
    can name a class after it.

    Args:
        hash_algorithm: The hash to name.

    Returns:
        An uppercase name such as ``SHA3_256``.
    """
    return "".join(
        character if character.isalnum() else "_"
        for character in hash_algorithm.name.upper()
    )


def fingerprint_fact(hash_algorithm: hashes.HashAlgorithm) -> type[Fingerprint]:
    """Return a :class:`Fingerprint` fact that uses `hash_algorithm`.

    pyinfra instantiates short facts without arguments, so the hash cannot be
    passed at call time. This factory bakes it into a subclass whose
    :attr:`~Fingerprint.hash_algorithm` is set, which can then be used like any
    other fact::

        Sha512 = fingerprint_fact(hashes.SHA512())
        host.get_fact(Sha512)

    Args:
        hash_algorithm: The hash to fingerprint with.

    Returns:
        A subclass of :class:`Fingerprint`.
    """
    return type(
        f"{_hash_name(hash_algorithm)}Fingerprint",
        (Fingerprint,),
        {"hash_algorithm": hash_algorithm},
    )


#: Fingerprint specialisations for the common hashes. The base
#: :class:`Fingerprint` already defaults to SHA-256, so
#: :class:`SHA256Fingerprint` is the same algorithm under a self-documenting
#: name. MD5 and SHA-1 are insecure hashes, but here they only identify a
#: certificate, for example to match what a legacy tool prints; they are not
#: used to prove authenticity.
SHA256Fingerprint = fingerprint_fact(hashes.SHA256())
SHA512Fingerprint = fingerprint_fact(hashes.SHA512())
MD5Fingerprint = fingerprint_fact(hashes.MD5())  # nosec B303
SHA1Fingerprint = fingerprint_fact(hashes.SHA1())  # nosec B303
