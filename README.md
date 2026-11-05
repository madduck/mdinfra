# madduck's resources for pyinfra

This module provides resources for use with [pyinfra](https://pyinfra.com).

It's all work-in-progress, expect more resources and docs soon.

## Hostnames

The `mdinfra.facts.server` module provides a `Hostname` fact. It returns the
short hostname and forwards to `hostname --fqdn` when `fqdn=True` is passed:

```python
from pyinfra import host
from mdinfra.facts.server import Hostname

short = host.get_fact(Hostname)
fqdn = host.get_fact(Hostname, fqdn=True)
```

The fact replaces pyinfra's own `Hostname` fact, which cannot return the
fully-qualified domain name.

## User IDs

The `mdinfra.facts.server` module provides a `UserID` fact. It returns the
numeric user ID of the user the deployment runs as:

```python
from pyinfra import host
from mdinfra.facts.server import UserID

uid = host.get_fact(UserID)
```

Pass `username` to look up a different user:

```python
uid = host.get_fact(UserID, username="www-data")
```

The fact complements pyinfra's own `User` fact, which returns the user's name
rather than the numeric ID.

## TLS certificate fingerprints

The `mdinfra.facts.sslcert` module provides a `Fingerprint` fact. It reads a
host's own certificate from `/etc/ssl/certs/<hostname>.pem` and returns its
SHA-256 fingerprint as lowercase hex digits, without the colons that
`openssl x509 -fingerprint` prints:

```python
from pyinfra import host
from mdinfra.facts.sslcert import Fingerprint

fingerprint = host.get_fact(Fingerprint)
```

Pass `path` to read a different file:

```python
fingerprint = host.get_fact(Fingerprint, path="/etc/ssl/certs/mail.crt")
```

The hash is SHA-256 by default. The module exports ready-made facts for
SHA-256, SHA-512, MD5, and SHA-1:

```python
from mdinfra.facts.sslcert import SHA512Fingerprint

fingerprint = host.get_fact(SHA512Fingerprint)
```

For any other hash, call `fingerprint_fact` with a hash from
`cryptography.hazmat.primitives.hashes`, which the module re-exports:

```python
from mdinfra.facts.sslcert import fingerprint_fact, hashes

Sha3Fingerprint = fingerprint_fact(hashes.SHA3_256())
fingerprint = host.get_fact(Sha3Fingerprint)
```

The fact returns `None` when the file is missing or holds no certificate. The
file is read through pyinfra's `FileContents` fact, so the result is cached per
path.

## Masking systemd units

The `mdinfra.operations.systemd` module provides `mask` and `unmask`
operations. They mask a unit so that systemd cannot start it, or undo that
masking:

```python
from mdinfra.operations import systemd

systemd.mask(
    name="Mask the apt-daily timer",
    unit="apt-daily.timer",
)

systemd.unmask(
    name="Unmask the ssh service",
    unit="ssh.service",
)
```

Both operations are idempotent: they check the unit with the
`mdinfra.facts.systemd.Enabled` fact and issue the `systemctl mask` or
`systemctl unmask` command only when the unit's state does not match. Pass
`user_mode=True` to act on the per-user systemd manager instead of the system
manager.

## Deployments

The `mdinfra.deploys` modules group operations into deployments. A deployment
prepares a host for a specific purpose. Call it from a deploy file:

```python
from mdinfra.deploys import sshuser

sshuser.disable_systemd_user_session()
```

The `mdinfra.deploys.sshuser` module prepares a host for SSH user sessions.
Its `disable_systemd_user_session` deployment masks the systemd service of the
deployment user. As a result, systemd does not start a per-user manager for
that user.

The deployment reads the user ID from the `mdinfra.facts.server.UserID` fact.
It then masks `user@<uid>.service` through `mdinfra.operations.systemd.mask`.
The mask operation is idempotent, so running the deployment again does
nothing.

## Legalese

It is released under the terms of the MIT Licence.
