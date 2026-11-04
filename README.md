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

The fact returns `None` when the file is missing or holds no certificate. The
file is read through pyinfra's `FileContents` fact, so the result is cached per
path.

## Legalese

`mdinfra` is © 2026 martin f. krafft <mdinfra@pobox.madduck.net>.

It is released under the terms of the MIT Licence.
