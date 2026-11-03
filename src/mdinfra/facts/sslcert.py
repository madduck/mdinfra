"""Facts about TLS certificates stored on a host."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from pyinfra.api.facts import FactBase, ShortFactBase
from pyinfra.context import host
from pyinfra.facts.files import FileContents
from pyinfra.facts.server import Hostname

if TYPE_CHECKING:
    from collections.abc import Iterable

#: Where the host's own certificate lives: ``/etc/ssl/certs/{hostname}.pem``.
DEFAULT_CERT_PATH = "/etc/ssl/certs/{hostname}.pem"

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
    return DEFAULT_CERT_PATH.format(hostname=host.get_fact(Hostname))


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


def parse_fingerprint(lines: Iterable[str] | None) -> str | None:
    """Return the SHA-256 fingerprint of the first certificate in `lines`.

    Args:
        lines: The lines of a PEM file, as :class:`FileContents` returns them.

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
    return certificate.fingerprint(hashes.SHA256()).hex()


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
        return self._contents.command(resolved)  # type: ignore[no-any-return,no-untyped-call]

    def process(self, output: list[str]) -> list[str] | None:
        """Return the file contents, or ``None`` if the file does not exist.

        Args:
            output: The lines the command printed.

        Returns:
            The lines of the file, or ``None``.
        """
        return self._contents.process(output)  # type: ignore[no-any-return,no-untyped-call]


class Fingerprint(ShortFactBase[str | None]):
    """Return the SHA-256 fingerprint of a TLS certificate on the host.

    The certificate is read by :class:`FileCertificate`, so the result is cached
    per path like any other fact. The fingerprint is the lowercase hex digest
    without colons, for example ``f916beba2e228fda…``. If the file holds more
    than one certificate, it is that of the first one.

    Args:
        path: Path to the certificate file. Defaults to the host's own
            certificate, see :func:`default_cert_path`.

    Yields:
        The fingerprint, or ``None`` if the file is missing or holds no
        certificate.
    """

    fact = FileCertificate

    def process_data(self, data: list[str] | None) -> str | None:
        """Extract the fingerprint from the certificate file contents.

        Args:
            data: The lines that :class:`FileCertificate` returned, or ``None``
                if the file does not exist.

        Returns:
            The fingerprint, or ``None``.
        """
        return parse_fingerprint(data)
