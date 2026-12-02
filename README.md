# madduck's resources for pyinfra

Facts, operations, and deployments for [pyinfra](https://pyinfra.com).

## Hostnames

The `mdinfra.facts.server` module provides a `Hostname` fact. It returns the
short hostname and forwards to `hostname --fqdn` when `fqdn=True` is passed:

```python
from pyinfra import host
from mdinfra.facts.server import Hostname

short = host.get_fact(Hostname)
fqdn = host.get_fact(Hostname, fqdn=True)
```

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

The hash is SHA-256 by default. The module exports ready-made facts for SHA-256,
SHA-512, MD5, and SHA-1:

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

Use `PublicKeyFingerprint` to hash the first certificate’s public key rather
than the certificate itself. The result stays the same when a renewal keeps the
key. Use `SHA1PublicKeyFingerprint` if a peer expects SHA-1 pins. Both facts
return hexadecimal digits without colons.

## Systemd operations

The `mdinfra.operations.systemd` module provides `mask` and `unmask` operations.
They mask a unit so that systemd cannot start it, or undo that masking:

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

Use `systemd.reload_if_changed` after operations that write system units or
files that change their settings. Pass the results of those operations and a
`name` for the reload. The reload runs with sudo only if a write changes a file.

## Managed files

Use `mdinfra.operations.files.ensure_directory` to create or update a remote
directory with sudo. It sets the owner and group to `root` and the mode to
`0755` by default. Pass `user`, `group`, or `mode` to set different values.

Use `mdinfra.operations.files.write_executable` to install trusted text as a
root-owned script with mode `0755`. Start the script with its interpreter line.
The parent directory must exist unless you pass `create_remote_dir=True`.

Use `mdinfra.operations.files.write_template` to write one file from a Jinja
template. Use `write_files` to write several files in one Pyinfra operation.
Both use `ManagedFile` from `mdinfra.util` to describe each file. Local
templates in `./templates` take precedence over package templates. Pyinfra
compares each remote file before writing it. If a write fails, the batch stops
and keeps the files it already wrote.

mdinfra adds `# Managed by mdinfra` to the text files and fragments it
generates. For a script template, set `insert_after_line=1` on `ManagedFile` to
keep the interpreter line first. The default, `0`, puts the comment at the top.
Set `comment` to a format such as `"<!-- {} -->"` for a different comment
syntax. Set `comment=None` for text that must stay unchanged, such as the login
message. When mdinfra edits part of a shared file, it marks only that part. It
leaves copied files and service-generated databases unchanged.

Call `mdinfra.operations.files.with_managed_header` to mark text you generate
without a template. Pass `message` to use a different ownership message.

Pass `write_files` a tuple of files or a named function that returns the tuple.
If the file list varies by host, use a function with the same name on each host.
Pyinfra 3.11 uses the function name instead of the file list to group the writes
into one operation.

## Deployments

mdinfra installs configuration in service-specific locations under `/etc`. It
installs systemd units and hooks where the host services look for them. It
groups its other files under `/usr/local/libexec/mdinfra`, `/var/lib/mdinfra`,
`/var/log/mdinfra`, `/var/cache/mdinfra`, and `/run/mdinfra`.

The `mdinfra.deploys` package groups operations into deployments. A deployment
prepares a host for a specific purpose. Deployments take configuration as
function arguments. They do not read `host.data`. For a dictionary argument,
omitted values, `None`, or an empty dictionary use the built-in defaults. Call a
deployment from a deploy file:

```python
from mdinfra.deploys import sshuser

sshuser.disable_systemd_user_session()
```

The `mdinfra.deploys.sshuser` module prepares a host for SSH user sessions. Its
`disable_systemd_user_session` deployment masks the systemd service of the
deployment user. As a result, systemd does not start a per-user manager for that
user.

The operation reads the user ID without sudo, then uses sudo to mask
`user@<uid>.service` if needed. Pyinfra reports one operation even when the user
IDs differ across hosts.

### Login message

`mdinfra.deploys.motd.ensure()` installs a root-owned hook in
`/etc/update-motd.d`. The hook prints `/var/cache/mdinfra/motd`, or prints
nothing if it cannot read that file. The `mdinfra` account owns the cache
directory, not the executable hook. If root starts the hook, it reads the cache
as `mdinfra`, so a link in that directory cannot grant root read access.
Override `templates/motd.j2` to change the message. Use `{{ host.name }}` in the
template to include the host name. Pyinfra reports one write operation with a
separate result for each host.

### Let's Encrypt certificates

Use `mdinfra.contexts.certificates.Certificates` in a deploy for a Debian host
that runs systemd. Declare each certificate once with `issue()`. The publisher
installs the files even if no service subscribes. Call `use()` for each service
that needs a reload when the certificate changes. Pass the returned
`Certificate` to the daemon’s configuration template. Use `tls.fullchain` for
the chain and `tls.private_key` for the key.

```python
from pyinfra.operations import files

from mdinfra.contexts.certificates import Certificates

with Certificates(
    server="dns.example.org",
    zone="validation.example.org",
    tsig_key=dns_update_secret,
) as certificates:
    certificates.issue("example.org", "www.example.org")
    tls = certificates.use("example.org", service="nginx.service")
    files.template(
        src="templates/nginx/site.conf.j2",
        dest="/etc/nginx/sites-available/site.conf",
        tls=tls,
        _sudo=True,
    )
```

Use the primary name from `issue()` to subscribe another service to the same
certificate. Pass the full systemd unit name to `use()`. To get the same paths
without a subscription, call `Certificate.for_name()` with the primary name. For
an additional name on a certificate, you can use a wildcard such as
`*.example.org`. By default, the published key belongs to `root` and the `root`
group. For a service that runs without root, pass its existing group as `group`
to `issue()`. All subscribers to that certificate use the key and chain in
`/var/lib/mdinfra/certificates/<name>/current`. Here, `<name>` is the primary
name passed to `issue()`.

Any local user can read the published chain (`fullchain.pem`, mode `0644`). Only
root and the configured group can read the private key (`privkey.pem`, mode
`0640`). Each certificate directory and each slot directory (`slot-a` or
`slot-b`) has mode `2755`.

When the context closes without an error, it installs dehydrated and `nsupdate`,
a tool that updates DNS records. The `acmecert` account runs dehydrated. The
account’s home directory, `/var/lib/acmecert`, belongs to `acmecert:acmecert`
with mode `2755`. Dehydrated keeps its private files in
`/var/lib/mdinfra/letsencrypt`. After each renewal run, systemd starts a
separate publisher. If a key or chain changes, the publisher selects both files
together before it reloads the affected services. Each active service gets at
most one reload per run, even if it uses several changed certificates. The
publisher does not start or restart services. If a reload fails, the publisher
retries it on its next run.

Pyinfra labels publisher setup `certificates` and renewal setup `letsencrypt`.
It runs publisher setup first. Renewal sets ownership and permissions on its own
subdirectories, not on the shared `mdinfra` parent directories.

Pass the DNS update server as `server`. To specify a port, add a space and the
port number after the server name. Pass the update zone as `zone`. The TSIG key
name must match the zone. TSIG is the method that signs the DNS updates. Get the
Base64-encoded `tsig_key` from your secret store. Pass `hash_algo` if the key
uses an algorithm other than `hmac-sha512`. The deploy stores these values in
`/etc/dehydrated/env` as `root:acmecert` with mode `0640`. The
`nsupdate-wrapper` script reads that file and sends the key to `nsupdate` on
standard input. The domain list is in `/etc/letsencrypt/domains.txt`.

For each name, point its `_acme-challenge` CNAME to `<name>.<zone>.`. For
example, point `_acme-challenge.www.example.org.` to
`www.example.org.validation.example.org.`. The CNAME points the validation
request to a record that `acmecert` can update.

If `/var/lib/mdinfra/letsencrypt/accounts` does not exist as a directory, the
deploy runs `dehydrated --register --accept-terms` as `acmecert` before it
installs the timer. This command accepts the certificate authority’s terms on
your behalf.

By default (`immediate=True`), the deploy queues a background run before it
installs `acmecert.timer` if it changes renewal or publisher setup. It also
queues a run if an issued chain or key is missing or empty, or if systemd marks
the renewal service as failed. If renewal is already running or starting, the
deploy skips that step. Pass `immediate=False` to install and start the timer
without queuing a run. The timer handles routine expiry checks. It runs daily
with a random delay of up to three hours.

On a new host, wait for the first publication before you start a service that
needs the files. A subscription does not apply changes to the daemon’s own
configuration.

To see the renewal and publication results, run
`sudo journalctl -u acmecert.service -u acmecert-publish.service` on the target
host. To retry publication without requesting certificates, run
`sudo systemctl start acmecert-publish.service`.

If you only need issuance, use `mdinfra.deploys.letsencrypt.ensure()` with the
same DNS arguments. Pass one string or list of names per certificate in
`domains`. This deploy does not publish the certificates or configure service
subscriptions.

To list certificates on the target host, run `/usr/local/bin/cert-info`. The
command prints a JSON array. It lists the current files from dehydrated as
`issued` and the current copies for services as `published`. A certificate can
appear in both stores.

Without `sudo`, you can list the published certificates. To include issued
certificates from dehydrated’s private directory, run
`sudo /usr/local/bin/cert-info`. The command omits old copies, unreadable
certificates and certificates without a `fullchain.pem` file.

Each entry gives the directory `name`, the `store`, and the `paths` of the
certificate, chain, full chain and private key files that exist. The command
lists private key paths but does not read the keys. `cn` is the certificate’s
common name. `subject_alt_names` lists the DNS names and IP addresses in its
Subject Alternative Name extension. `not_before` and `not_after` give the start
and end of the certificate’s validity in ISO 8601 UTC. The certificate does not
record a separate issue timestamp.

The `fingerprints` object contains `certificate` and `public_key` objects for
the first certificate in `fullchain.pem`. A fingerprint is a hash of data in a
fixed format. The command hashes the DER bytes of the certificate and the DER
bytes of its public key in SubjectPublicKeyInfo format. Each object contains
`md5`, `sha1`, `sha256` and `sha512` as lowercase hex strings without colons.
Use MD5 and SHA-1 only to compare values from legacy tools.

The `subscribers` array lists the systemd services registered for the
certificate with `use()`. Any user can read the list in
`/var/lib/acmecert/subscribers.json`. The deploy uses the `acmecert` account to
compare the file and replaces it only if its contents, owner, group or mode
differ. The file belongs to `acmecert:acmecert` and has mode `0644`. When you
run `cert-info` as root, it reads the list with `acmecert` permissions. The
array is empty if no service subscribes. It does not show whether a service is
running or which certificate it serves.

### Postfix Submission client

Call `mdinfra.deploys.postfix.client()` on Debian hosts that send mail through a
Submission relay. Submission is the SMTP service that accepts outgoing mail from
authorised clients. The deployment installs Postfix and writes
`/etc/postfix/main.cf`. By default, it listens only on loopback and verifies the
relay’s TLS certificate. Declare a certificate that Postfix can use as a TLS
client in the open `Certificates` context.

```python
from pyinfra import host

from mdinfra.contexts.certificates import Certificates
from mdinfra.deploys import postfix

relay = postfix.Relay("submission.example.org")
client = postfix.SubmissionClient(relay, certificate="build.example.org")

with Certificates(
    server="dns.example.org",
    zone="validation.example.org",
    tsig_key=dns_update_secret,
) as certificates:
    certificates.issue(client.certificate)
    postfix.client(
        settings=client,
        certificates=certificates,
        postfix=host.data.get("postfix", {}),
    )
```

`Relay` takes the DNS name that the client uses to connect and verify TLS. The
port defaults to `587`.

To add or change `main.cf` parameters, put them in the `postfix` host data
mapping. Use single-line strings for values. For example, set
`smtp_tls_loglevel` to `"2"` to change the TLS logging level. The deployment
sets `relayhost`, `smtp_tls_chain_files`, and `canonical_maps`. Do not put these
parameters in the mapping.

The deployment reloads Postfix after a configuration change. If
`inet_interfaces` changes, it restarts Postfix instead. A certificate update
only triggers a reload.

To rewrite `root` in sender and recipient addresses, pass `root_recipient` with
the replacement mailbox address. Omit it to leave those addresses alone.

### Postfix Submission server

Call `mdinfra.deploys.postfix.server()` on hosts that run the server role. The
deploy installs and enables Postfix. Supply the server’s `main.cf` and
`master.cf` separately. Postfix must see those files before it starts. If a
server certificate comes from `Certificates`, pass that open context as
`certificates` and the declared name as `certificate`. Renewal reloads Postfix.

Pass the same `SubmissionClient` settings to the client and server deploys. On
the server, pass those settings in a dictionary keyed by inventory hostname. The
server collects a client’s public-key fingerprint only if the client’s relay
name and port match those of the server.

```python
from mdinfra.deploys import postfix

relay = postfix.Relay("submission.example.org")
clients = {
    "build.example.org": postfix.SubmissionClient(relay, "build.example.org"),
    "batch.example.org": postfix.SubmissionClient(
        postfix.Relay("other-submission.example.org"), "batch.example.org"
    ),
}

postfix.server(relay=relay, clients=clients)
```

For the managed map, configure the Submission service to require TLS and ask for
client certificates. Use `permit_tls_clientcerts` in the relay policy. Set
`smtpd_tls_fingerprint_digest = sha1` and
`relay_clientcerts = hash:$config_directory/relay_ccerts.hash` in the server
configuration. The map contains the keys of clients that use this relay. Give
each client its own key so you can remove its access independently.

Run the server deploy with its clients in the active inventory. Wait for the
clients to publish their certificates before the first run. If a required
fingerprint is missing or map compilation fails, the live map stays in place. On
success, Postfix reloads only if the deploy installs a new map. Omit `clients`
to leave the map unmanaged. Pass an empty mapping to publish an empty map.

Use `postfix.aliases(entries={"postmaster": "root", "root": "ops@example.org"})`
if the host needs a managed `/etc/aliases`. Pass the complete alias mapping.
Postfix must use `/etc/aliases` for its alias database. The deploy runs
`newaliases` if the file changes or the database is missing.

### Disable Puppet

The Puppet deploy stops `puppet.service` and masks it so systemd cannot start it
again. It leaves the `puppet-agent` package installed by default.

```python
from mdinfra.deploys import puppet

puppet.disable()
```

On hosts that use APT, pass `purge=True` to remove the installed package and its
package configuration files after masking the service.

Use `puppet.cleanup()` to remove specific files and directories from each target
host. Pass exact paths, not patterns. The deploy removes listed directories and
their contents. Pyinfra reports one operation for the list and reports no
changes if every path is already absent.

```python
puppet.cleanup(paths=["/etc/puppetlabs/puppet/puppet.conf", "/var/cache/puppet"])
```

### Root configuration

The `mdinfra.deploys.rootconfig` module provides the `ensure` deployment. It
syncs a local directory to `/root` and installs command aliases:

```python
from pathlib import Path

from mdinfra.deploys import rootconfig

rootconfig.ensure(
    homedir=Path("root"),
    aliases={"ll": "ls -la", "journal": "journalctl -e"},
)
```

Both arguments are optional. If `homedir` points to a directory, including
through a symlink, the deployment copies its contents with `files.sync`. It
explicitly sets `delete=False` to preserve remote files absent locally. If the
path is missing or is not a directory, the deployment skips the sync.

Each entry in `aliases` creates a root-owned executable file in
`/usr/local/sbin` with mode `0755`. For example, `{"ll": "ls -la"}` creates
`/usr/local/sbin/ll` with these contents:

```sh
#!/bin/sh
exec ls -la "$@"
```

Use filenames as keys and trusted shell commands as values. The deployment
inserts command values as shell text without quoting or escaping them. The
script passes its arguments to the command unchanged. Pyinfra reports all alias
installs as one operation. The home directory sync is a separate operation. Both
operations use sudo. An omitted or empty alias mapping installs no scripts.

### Sudoers context

`mdinfra.contexts.sudoers.Sudoers` manages the sudo rules for one host. Create
it inside your deployment function. After the block exits without an error, the
context schedules the installation of `sudo` on hosts that use APT and writes
`/etc/sudoers` as `root:root` with mode `0660`. The file loads `/etc/sudoers.d`
first and `/etc/sudoers.local.d` second.

Before you run the deployment, make sure that you have a separate way to get
root access. The context removes unregistered files and links from
`/etc/sudoers.d`. Keep rules that Pyinfra does not manage in
`/etc/sudoers.local.d`. The context creates both directories if needed and does
not change the local rules. The local directory must not grant write permission
to its group or other users.

Pass the configuration to `Sudoers(...)`. Use an empty block when you only need
the built-in rules:

```python
from mdinfra.contexts.sudoers import Sudoers
from mdinfra.sudoers import SudoConfig

with Sudoers(
    config=SudoConfig(passwd_tries=3),
    username="mdinfra",
    no_password_group="sudonopw",
):
    pass
```

All three arguments are optional. `mdinfra.sudoers.SudoConfig` defines the
values in `00-defaults`. Without a `config` argument, sudo allows one password
attempt and requires a terminal. `01-mdinfra` lets the `username` account use
sudo without a password or a terminal. The account must already exist and
defaults to `mdinfra`. The `LOCALHOST` alias matches `localhost`, the host name
and its short form.

If you set `no_password_group`, the context creates that system group. Its
members can use sudo without a password. The same file lets members of the
`sudo` group use sudo with a password. If you leave `no_password_group` unset,
the context omits both group rules and removes any `00-sudogroup` file.

A fragment is a file of sudo rules that loads as part of the full policy. If
other deploys need to add rules, pass them the open `Sudoers` context. Register
a fragment template with a name that contains only ASCII letters, digits,
hyphens and underscores. Use a numeric prefix to control the load order.

```python
from mdinfra.contexts.sudoers import Sudoers

with Sudoers() as rules:
    rules.register_fragment("10-backup", template="backup/sudoers.j2")
```

On the host, `visudo --check` makes sure that each staged file and the full
policy, including local rules, are valid. If a check fails, the context does not
replace or remove live sudo rules. Pyinfra lists `Validate and install sudoers`
once for all hosts in the deploy. Each host reports `Success` if the policy
changes, or `No changes` if the installed policy is valid and matches the plan.

### Kernel settings with sysctl

On a Debian host with systemd, use `mdinfra.deploys.sysctl.ensure()` to enforce
kernel settings. Pass a dictionary of dotted sysctl keys and their values. Use
integers or single-line strings as values.

```python
from mdinfra.deploys import sysctl

sysctl.ensure({"vm.swappiness": 20})
```

If other deploys need to add settings, use `Sysctl` instead of
`sysctl.ensure()`. Pass the open context to those deploys so that they can call
`require()`.

```python
from mdinfra.contexts.sysctl import Sysctl

with Sysctl({"vm.swappiness": 20}) as settings:
    required = {"fs.inotify.max_user_watches": 65536}
    settings.require(required, source="example", prio=40)
```

Both forms write the explicit settings to `/etc/sysctl.d/90-mdinfra.conf`. Each
`require()` call writes `<prio>-<source>.conf` in the same directory. Use a
priority from 0 to 99 (default 50). File names use two digits, such as
`05-example.conf`. Lower numbers load first. Start the source with an ASCII
letter or digit. The remaining characters can also include hyphens and
underscores. If two managed files request different values for the same key, the
context fails before it applies any settings. Repeating an identical request for
the same file has no effect.

mdinfra owns the top-level files and symlinks in `/etc/sysctl.d`. Store manual
`*.conf` files in `/usr/local/lib/sysctl.d`. The `/etc/sysctl.d/local` symlink
points there. mdinfra removes unlisted files and links from `/etc/sysctl.d`,
including files from packages. It does not descend into directories or replace a
non-link at `/etc/sysctl.d/local`.

On successful exit, the context processes the files in priority order. It
applies the live settings for each file before it writes that file. If a live
write fails, the context does not write that file or reload the service. Changes
to earlier files remain. Operations that a deploy schedules inside the context
run before the sysctl changes.

Pyinfra reports `Configure sysctl globals` for the main file and the removal of
unlisted files and links. It reports `Configure sysctl for <source>` for each
requested file.

Under `Reload procps settings`, the context reloads or restarts
`systemd-sysctl.service`. If Pyinfra detects a Debian version below 14, the
context uses `procps.service` instead. This applies all sysctl files, including
manual files. A file that loads later can override a value. Removing a setting
from the plan does not reset its live value.

### Firewall context

`mdinfra.contexts.firewall.Firewall` collects network requirements for one host.
Create it inside your deployment function. The context schedules the complete
policy after the operations in the body. Pyinfra logs firewall operations as
`nftables | Install nftables`, for example. If an enclosing deploy has a name,
Pyinfra puts that name first. Operations in the body keep their own names. The
live firewall stays in place until nftables accepts the complete policy. On a
fresh host, keep other network protection in place until the deploy applies its
policy.

```python
from pyinfra.api.deploy import deploy

from mdinfra.contexts.firewall import Firewall


@deploy()
def configure_host() -> None:
    with Firewall({"safety_22_hatch": True}) as firewall:
        firewall.allow_port("web/https", port=443, protocol="tcp")
        firewall.allow_port("application/data", port=(9000, 9010), protocol="udp")
```

The baseline permits outgoing traffic, loopback, essential ICMP, and established
connections. It blocks new incoming and forwarded connections except TCP port 22
when `safety_22_hatch=True`, the default. It ignores both `local.d` and
`include.d`. It does not load configured open ports, SSH tracking, or other
service exceptions.

Set `safety_22_hatch=False` only when you have another way to access the host.
The hatch applies to both baseline and complete policies, independently of
`accept_incoming_ssh`. To close TCP port 22 in the complete policy, disable both
options and omit any explicit request for that port. Pass configuration
explicitly, for example `Firewall(host.data.get("nftables", {}))`. The context
does not read inventory configuration itself.

Each `allow_port` call registers an incoming TCP or UDP port or inclusive range.
The optional `source` and `interface` arguments restrict the match. Use a
stable, owner-qualified name. Repeating an identical request has no effect.
Conflicting requests, nested contexts, re-entry, and requests outside the body
raise errors.

For sets, custom chains, and other nftables rules, register a template fragment:

```python
firewall.register_fragment(
    "application/custom",
    template="application/firewall.j2",
    context={"port": 9000},
    priority=30,
)
```

The firewall renders this template into `include.d/30-application_custom.nft`.
The priority ranges from 0 to 99 and defaults to 50. Lower prefixes load first.
Names share a namespace with `allow_port` requests. Identical registrations have
no effect. Conflicting registrations and collisions with built-in files fail.
The fragment receives `table_name` and `input_chain_name` from the firewall.
Caller variables cannot replace those values. Use `firewall.template_context`
when rendering helper scripts that need the same table and chain names.

Fragments can extend the scaffold's `input_pre`, `input_new`, `forward_pre`,
`forward_new`, `output_pre`, and `output_new` chains. The `_pre` chains run
before connection-state handling. The `_new` chains handle new connections.
Deployments own their rule templates and runtime helpers. The firewall context
owns the systemd units that run after policy loads.

A reload callback is an executable that restores a service’s firewall state.
Install it as a root-owned executable. Pass its absolute path and the daemon’s
systemd service name to `firewall.on_reload()`:

```python
firewall.on_reload(
    "application.service",
    callback="/usr/local/libexec/mdinfra/application/restore-nftables",
)
```

Register one callback per service. Repeating an identical registration has no
effect. A different callback for the same service fails. The callback receives
`full` if the firewall configuration flushes the entire ruleset, or `managed` if
it replaces only the managed table. Restore interface sets in either mode. If
the service needs to rebuild deleted rules, do so before restoring the sets. The
baseline omits service sets, so tolerate their absence.

Each callback runs in a separate systemd unit, for example
`mdinfra-nftables-reload-application.service`. It runs after the firewall and
any pending start of the daemon. After it loads the policy, Pyinfra waits for
the callbacks. Hosts with callbacks share one operation named
`nftables | Run firewall reload callbacks`. Each host runs only its own
callbacks. Systemd queues the callbacks after a successful firewall start or
reload. In that case, the firewall command can return before the callbacks
finish. If a callback fails, read its systemd journal and restart its unit to
retry it. A failed or skipped policy load does not run callbacks.

The context owns every `*.nft` file in `/etc/nftables/include.d`. It uses `sudo`
to list the directory and remove files that the complete plan does not use. Put
manually maintained rules in `/etc/nftables/local.d`. Both directories load only
in the complete policy. Declare every service requirement on each run. Omitting
a requirement removes it.

Finalisation writes the complete-policy files in one Pyinfra operation named
`nftables | Write the complete firewall configuration`. Hosts share this
operation even if they request different files. Each file keeps its own content
comparison, ownership, permissions, and `--diff` output. Dry runs render every
file and show all file diffs. Unchanged files are not uploaded. A failed write
stops the batch and prevents complete-policy application and callbacks. Earlier
writes remain on disk. Baseline and service-unit writes remain separate from
this batch, as do policy validation and application.

The editable configuration defines the scaffold in `/etc/nftables/baseline.nft`.
With default settings, `/etc/nftables/ruleset.nft` contains only these includes:

```nft
include "./baseline.nft"
include "./local.d/*.nft"
include "./include.d/*.nft"
```

Non-default interface, outgoing, or ICMP settings add small overrides before the
rule directories load. The scaffold is not expanded again. The baseline's
management and outgoing defaults follow the extension chains, so they do not
bypass SSH source tracking or explicit service rules.

After the file writes and removals, the deploy compares the complete policy,
including both rule directories, with the last accepted snapshot. The host
records which snapshot it loaded on this boot. If that snapshot still matches
the files and the managed table exists, the deploy runs `nft --check` on the
snapshot. If validation passes, Pyinfra reports “No changes” for
`Validate, apply, and select the complete firewall` and skips the load. The
deploy checks the systemd service separately. A dry run lists the load as a
possible change because it does not write the files or compare the final policy.

If the policy needs a load, the deploy copies it to a private snapshot under
`/var/lib/mdinfra/nftables`. It runs `nft --check` on the copy before it applies
the policy in one nftables transaction. After a successful load, it points
`/var/lib/mdinfra/nftables/current` to that snapshot.

If a service operation fails, even with `_ignore_errors`, the deploy does not
apply the policy. A Python exception in the context body prevents finalisation.
It does not undo previously scheduled operations.

#### Reload the firewall

Do not reload during a deploy. If a deploy fails, finish a successful deploy
before reloading. The files on disk can contain only part of the intended
policy, and `nft --check` can still accept them.

After you edit local rules, run `sudo systemctl reload nftables.service`. The
service validates and applies a copy of the complete policy from
`/etc/nftables`, even if the files have not changed. If validation or the
nftables load fails, the live policy and the last accepted snapshot stay in
place.

To restore the last accepted snapshot without applying edits on disk, run
`sudo systemctl restart nftables.service`. On restart or reboot, the service
loads the accepted snapshot, or the baseline if none exists. Use the systemd
commands to run registered callbacks. A direct load with `nft -f` bypasses them.

Use `./` include paths relative to the policy root. Keep included files under
`local.d` or `include.d` so the snapshot captures them. An absolute include can
read a file outside the snapshot and change what the service loads after reboot.
Keep the baseline self-contained.

Stopping the systemd unit leaves the current firewall active.

### nftables configuration

The firewall context installs the `nftables` package if it is missing. It leaves
package upgrades to the host's package policy. It also writes the ruleset and
starts a systemd unit that loads the ruleset before the network comes up. When
systemd enables `nftables.service`, it also makes the unit available as
`nft.service`.

Override `templates/nftables/baseline.j2` to change the scaffold. Override
`templates/nftables/ruleset.j2` to change the complete policy wrapper. The
wrapper includes the baseline and the rule directories.

For templates, Jinja searches `./templates` before the package templates. It
uses the same search order for imports and includes. nftables trims whitespace
around Jinja blocks and keeps trailing newlines. The firewall context owns
`/etc/systemd/system/nftables.service.d`. If you need to change the nftables
unit itself, use `firewall.register_service_drop_in()`. The context creates the
directory if a deploy registers a drop-in. It writes registered drop-ins and
callback units before it reloads systemd or applies the policy. A change to a
unit or drop-in triggers a systemd daemon reload.

```python
from mdinfra.contexts.firewall import Firewall

with Firewall(nftables={"openports": ["22/tcp SSH", "443/tcp HTTPS"]}):
    pass
```

To use firewall settings from the inventory, pass them explicitly:

```python
from pyinfra import host

from mdinfra.contexts.firewall import Firewall

with Firewall(nftables=host.data.get("nftables", {})):
    pass
```

The ruleset is structured as follows: filter table with `input`, `output`, and
`forward` hooks, each dispatching on the connection-tracking state into `_pre`,
`_new`, and `_related` chains, and falling through to a drop or reject policy.

The `nftables` argument holds the firewall settings:

<!-- prettier-ignore -->
| Key | Default | Meaning |
| --- | --- | --- |
| `unwalled_ifaces` | `["lo"]` | Interfaces that bypass filtering. |
| `accept_all_icmp` | `false` | Accept all ICMP after a rate limit. |
| `answer_icmp_echo` | `true` | Answer ICMP echo requests (ping). |
| `accept_incoming_proto41` | `false` | Accept IPv6-in-IP (see below). |
| `accept_incoming_ssh` | `true` | Accept incoming SSH. |
| `safety_22_hatch` | `true` | Always permit incoming TCP port 22. |
| `accept_output` | `true` | Accept outgoing traffic by default. |
| `reject_instead_of_drop` | `false` | Reject instead of drop. |
| `openports` | `[]` | Ports to open (see below). |
| `chain_priority` | `"filter - 1"` | Filter-chain hook priority. |
| `enforce_entire_ruleset` | `false` | Flush all tables on reload. |
| `boot_enabled` | `true` | Enable the unit at boot. |
| `table_name` | `"filter"` | The name of the managed table. |

Set `accept_incoming_proto41` to `true` to accept IPv6-in-IP from any source, or
to a source address or network to restrict it. Set `enforce_entire_ruleset` to
`true` to flush the whole ruleset on reload. By default, the firewall replaces
only its `inet` table. It leaves tables in other address families in place.

Run the deployment to apply changes to the editable policy. A service reload
loads the selected policy, not the editable draft.

The `nftables.openports` list holds the ports to open. Each entry is
`port[/protocol[/interface]] [comment]`, where `protocol` is `tcp`, `udp`, a
family (`4` or `6`), both (`tcp4`), or empty for both protocols. Use numeric
ports from 1 to 65535. For a range, use `8000:8010` or `8000-8010`. IPv4 and
IPv6 rules use separate files and match packets in the same `inet` table.
Entries that produce the same filename are rejected.

For example:

```python
with Firewall(
    nftables={
        "reject_instead_of_drop": True,
        "openports": [
            "22/tcp SSH",
            "80/tcp HTTP",
            "443/tcp HTTPS",
            "51820/udp WireGuard",
        ],
    },
):
    pass
```

### Blocklist

Call `blocklist.ensure()` with an open firewall context. The deploy registers
`/etc/nftables/include.d/05-blocklist.nft` and installs `/usr/local/sbin/ban`.
The fragment defines `inet blocklist`, separate from the host firewall table.
Use a different name for the host firewall table. The baseline policy does not
load the blocklist.

```python
from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import blocklist

with Firewall() as firewall:
    blocklist.ensure(firewall=firewall)
```

The blocklist drops incoming and forwarded packets from banned IPv4 and IPv6
sources, including packets from established connections. The allowlist exempts
loopback addresses from bans. Exempt traffic still follows the other firewall
rules. Do not ban the source of your management connection. A ban can cut off
SSH access even if the SSH safety hatch is enabled.

After the complete firewall policy loads, run these commands on the target host:

```sh
sudo ban 102.0.2.10 timeout 1h30m comment 'Repeated failed logins'
sudo ban 2001:db8::/64
sudo ban --query 102.0.2.10
sudo ban --list -n
sudo ban --unban 102.0.2.10
```

Pass an IP address or a network in CIDR notation, such as `102.0.2.0/24`. For a
temporary ban, use `timeout` with seconds or units `d`, `h`, `m` and `s` in that
order. Without a timeout, the ban stays until you remove it. To change a ban,
add the same address or network again. Use `--list` without `-n` to request
names through reverse DNS. See [`ban(8)`](docs/ban.8) for command options.

`ban` saves entries under `/var/lib/mdinfra/blocklist`. The firewall restores
unexpired entries after a successful policy load, including at boot. After a
full ruleset load, bans do not apply until the recovery command runs. Use `ban`
to edit the blocklist sets. A `ban` update or firewall reload replaces entries
that you add directly to these sets.

A managed load replaces the blocklist deploy’s rules and preserves Fail2Ban’s
chains and sets in `inet blocklist`. If the complete policy omits the fragment,
a managed load leaves the live `inet blocklist` table in place.

### Mosh

The `mdinfra.deploys.mosh` module installs Mosh. If you pass an open firewall
context, it registers its UDP range. It does not write or apply firewall
configuration. Omit `firewall` or pass `None` to install Mosh without
registering firewall requirements.

```python
from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import mosh

with Firewall() as firewall:
    mosh.ensure(firewall=firewall)
```

Mosh defaults to `portrange=(60000, 61000)` and `require_ssh_connection=True`.
The Mosh deployment owns the IPv4 and IPv6 `recent_ssh_connections` sets and the
rules that populate them. The rules record client sources from established
inbound TCP/22 connections, not initial SYN packets. They match only the
connection's original direction. Tracking runs in `input_pre`, before the
firewall accepts established traffic. Entries expire 30 seconds after the last
matching packet. A completed TCP connection does not prove a successful SSH
login. The tracking rules do not accept SSH traffic. `accept_incoming_ssh`
controls the built-in SSH accept rule independently.

Set `require_ssh_connection=False` to accept the UDP range from any source. This
omits the tracking sets and rules. Use matching ports when starting Mosh
sessions. The deployment does not configure the Mosh server. The firewall
applies all service requirements together on exit.

Override `templates/mosh/rule.j2` to change the Mosh rules. The firewall context
supplies the table and input chain. Mosh supplies the port range and source
restriction.

### Syncthing

`syncthing.ensure()` installs Syncthing and requires an open `Sysctl` context.
It requests `fs.inotify.max_user_watches`, the Linux limit on file watches per
user. The default is `262144`. Set `settings["max_watchers"]` to use a different
limit. The context applies the value on exit.

```python
from mdinfra.contexts import Firewall, Sysctl
from mdinfra.deploys import syncthing

with Sysctl() as sysctl, Firewall() as firewall:
    syncthing.ensure(
        sysctl=sysctl, settings={"max_watchers": 524288}, firewall=firewall
    )
```

If you pass an open `Firewall` context, the deploy registers TCP port 22000 for
synchronisation and UDP port 21027 for local discovery. Both ports apply to IPv4
and IPv6. Omit `firewall` or pass `None` to skip firewall registration. The
deploy does not manage a Syncthing service.

### Fail2Ban

`fail2ban.ensure()` installs and enables Fail2Ban on APT hosts that use systemd.
The sudo rule requires sudo 1.9.10 or later. Pass open `Firewall` and `Sudoers`
contexts:

```python
from mdinfra.contexts.firewall import Firewall
from mdinfra.contexts.sudoers import Sudoers
from mdinfra.deploys import fail2ban

with Sudoers() as sudoers, Firewall() as firewall:
    fail2ban.ensure(firewall=firewall, sudoers=sudoers)
```

A jail watches logs and blocks addresses that match its rules. The `sshd` jail
blocks an address for one hour after five failures in an hour. The `recidive`
jail blocks an address for 30 days after three bans in three days. Both jails
read the systemd journal. The `recidive` jail can only see bans that Fail2Ban
logs to the journal. The deployment writes the jail files in
`/etc/fail2ban/jail.d` and the nftables action in `/etc/fail2ban/action.d`. It
leaves the log destination unchanged.

Add trusted operators to the `f2badmin` group. From a terminal, run `f2b status`
to list jails, `f2b get sshd banned` to list banned SSH addresses, or
`f2b unban 102.0.2.10` to remove a ban. The `/etc/sudoers.d/01-fail2ban` rule
allows status and ban queries and the removal of bans without a password. It
does not grant other Fail2Ban commands.

Fail2Ban sends TCP traffic from banned addresses to `block_policy` in the
`inet blocklist` table. If that chain does not exist when Fail2Ban adds a ban,
Fail2Ban creates it with one `drop` rule. If you also use the `blocklist`
deploy, Fail2Ban uses its allowlist and logging rules through `block_policy`.
When a jail stops, Fail2Ban removes its bans but leaves the chain and table in
place.

After the host firewall reloads its own table, the callback reloads Fail2Ban. If
the firewall flushes all tables, the callback restarts the jails and leaves the
daemon running. The jails restore active bans from the Fail2Ban database.

### Docker

`docker.ensure()` installs the `docker.io` and `docker-compose` packages. Use a
Docker Engine package that supports the `firewall-backend` option.

The deploy sets `iptables` and `ip6tables` to `false`, `ipv6` to `true`, and
`firewall-backend` to `nftables` in `/etc/docker/daemon.json`. It keeps all
other settings. Docker reads these settings when it starts.

Docker does not create its own firewall rules with these settings. The host
firewall must supply any rules that containers need for isolation, network
address translation (NAT), and access to published ports.

To allow traffic to and from Docker bridges in the host firewall, pass an open
`Firewall` context:

```python
from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import docker

with Firewall() as firewall:
    docker.ensure(firewall=firewall)
```

The integration queries the local Docker daemon for bridge networks. A bridge
connects containers to the host network. The `docker-ifaces` set includes the
default bridge and custom bridges, such as those that Compose creates. The host
firewall allows containers on those bridges to connect to host services. It also
accepts forwarded traffic to or from the bridges in its own table.

The `docker-nftables-sync.service` unit updates the set when Docker creates or
removes a bridge network. The unit runs
`/usr/local/libexec/mdinfra/docker/sync-nftables` and keeps its lock file in
`/run/mdinfra/docker`.

After a policy load, `mdinfra-nftables-reload-docker.service` asks the bridge
sync unit to restore the set if Docker is running. If you set
`enforce_entire_ruleset=True`, the callback restarts Docker before it restores
the set. The restart can interrupt running containers. Omit `firewall` to skip
host firewall integration.

### libvirt daemon

The `mdinfra.deploys.libvirt` module installs libvirt with its network and
nwfilter drivers. It installs `libvirt-clients` for network queries with `virsh`
and `python3` for the DNS hook. Its `ensure_daemon` deployment selects the
nftables backend in `/etc/libvirt/network.conf` and
`/etc/libvirt/nwfilter.conf`. It preserves other configuration in both files.

```python
from pyinfra import host

from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import libvirt

with Firewall(host.data.get("nftables", {})) as firewall:
    libvirt.ensure_daemon(host.data.get("libvirt", {}), firewall=firewall)
```

Pass the `libvirt` configuration dictionary explicitly. The deployment installs
the hook dispatcher, DNS forwarding hook, and guest defaults with or without a
firewall context. If you pass an open context, it registers guest-bridge
requirements and installs the firewall hook and recovery executable.

The libvirt deployment owns three firewall integration templates under
`src/mdinfra/templates/libvirt`:

- `integration-with-nft.sh.j2` installs
  `/etc/libvirt/hooks/network.d/integration-with-nft`.
- `integrate-with-libvirt.nft.j2` installs
  `/etc/nftables/include.d/20-libvirt.nft`.
- `restore-nftables.sh.j2` installs
  `/usr/local/libexec/mdinfra/libvirt/restore-nftables`.

Put local overrides for libvirt templates in `templates/libvirt`.

The deployment links `/etc/libvirt/hooks/network` to `libvirt-hook.sh` in the
same directory. It fails if the path exists and is not a symbolic link. Put
custom network hooks in `/etc/libvirt/hooks/network.d`.

#### Forward DNS for active networks

Configure the host `dnsmasq.service` to read `/etc/dnsmasq.d`. Restrict its
listeners so it does not bind the addresses that libvirt uses for DNS. For
example, use `bind-interfaces` and `interface=lo` for a host-only resolver. Keep
`servers-file` free for this deployment. dnsmasq allows only one such setting.

When a network starts, `forward-dns.py` writes
`/run/mdinfra/libvirt/network-<network>.conf`. The rule forwards the DNS zone
named after the network to libvirt’s DNS listener on the bridge address. The
network name must be a valid DNS name. For local records, set the network’s
libvirt `<domain>` to the same name. Set `localOnly="yes"` to stop libvirt from
sending unanswered queries for that zone back to the host resolver.

If libvirt does not run DNS on the bridge, the hook uses Nmap, if installed, to
ask for the DNS server in an IPv4 DHCP offer. DHCP supplies network
configuration to clients. The probe does not change the host’s addresses or
acquire a lease. The hook writes no rule if it finds no DNS address. The host
must be able to reach the DNS server through its existing network configuration.

The hook removes the rule when the network stops. It combines the active rules
in `/run/mdinfra/libvirt/servers` and reloads the running host dnsmasq when the
list changes. If the `servers-file` setting changes while the service runs, the
deployment tests the main configuration and drop-ins with `dnsmasq --test`. If
the test passes, the deployment restarts the service. At boot,
`systemd-tmpfiles` creates an empty list. Libvirt manages `/run/mdinfra/libvirt`
without setting ownership or permissions on `/run/mdinfra`. The hook applies
only to network events. It does not scan networks that are already active.

#### Configure guest defaults and firewall integration

The deployment adds a managed block at the top of `/etc/default/libvirt-guests`
to source `/etc/default/libvirt-guests.local`. It preserves the rest of the main
file. Assignments later in the main file take precedence over the local
defaults.

Set `libvirt.libvirt-guests.defaults` to a mapping of shell variable names to
values:

```python
libvirt.ensure_daemon(
    firewall=firewall,
    libvirt={
        "libvirt-guests": {
            "defaults": {
                "ON_BOOT": "ignore",
                "ON_SHUTDOWN": "shutdown",
                "SHUTDOWN_TIMEOUT": 300,
            },
        },
    },
)
```

The template writes one assignment per entry. It converts values to strings and
quotes them for the shell. Values are literal text, so shell variables and
commands in values do not expand. Use valid shell variable names as keys. An
omitted or empty mapping produces a local file without assignments. The
deployment installs this file as `root:root` with mode `0644`.

The dispatcher and network hooks are executable. The firewall helper has no
`.sh` extension because `run-parts` skips filenames that contain dots. The
dispatcher passes libvirt's arguments and network XML to each matching helper.
Libvirt runs `forward-dns.py` directly. The firewall hook adds the bridge to the
`libvirt_ifaces` set on `started` and removes it on `stopped`. The forwarding
rules delegate traffic on these interfaces to libvirt's own firewall rules.

The firewall context supplies the table and input chain for both rules and
runtime hooks. For example, set the table with
`Firewall({"table_name": "firewall"})`. The complete plan keeps the libvirt rule
only while the deployment registers it.

After a policy load, `mdinfra-nftables-reload-libvirtd.service` runs the libvirt
callback. If `nftables.enforce_entire_ruleset` is `true`, the callback runs
`systemctl restart libvirtd.service` before it restores bridge membership. A
daemon reload keeps libvirt’s cached chain state and cannot rebuild deleted
tables. A daemon restart clears that cache and rebuilds rules for active
networks. If the setting is `false`, the callback only restores bridge
membership.

The callback connects to `network:///system` with `virsh` and reads live XML for
each active network. It calls `integration-with-nft` with `started begin -`. It
does not call the dispatcher or other network hooks. Guest traffic can be
interrupted between the firewall load and recovery.

The initial interface set is empty. Set `libvirt.daemon.bridge_interfaces` to
include bridges immediately when the firewall rules load:

```python
hosts = [
    (
        "hypervisor.example.org",
        {"libvirt": {"daemon": {"bridge_interfaces": ["virbr0", "virbr1"]}}},
    ),
]
```

A failed daemon restart or query marks the recovery unit as failed. The network
helper logs nft failures without blocking libvirt. The restart command starts
libvirtd if it is inactive. This integration targets monolithic
`libvirtd.service`, not modular `virtnetworkd.service` installations. The daemon
restart does not stop or restart guest networks.

If libvirt runs when the deployment changes its backend or installs hooks,
restart the daemon during a maintenance window to activate them. With full
ruleset enforcement, the callback restarts libvirt as part of recovery.

## Legalese

It is released under the terms of the MIT Licence.
