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

## Masking systemd units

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

## Deployments

The `mdinfra.deploys` modules group operations into deployments. A deployment
prepares a host for a specific purpose. Deployments take configuration as
function arguments. They do not read `host.data`. For dict arguments, omitted
values, `None`, or empty dicts use the built-in defaults. Call a deployment from
a deploy file:

```python
from mdinfra.deploys import sshuser

sshuser.disable_systemd_user_session()
```

The `mdinfra.deploys.sshuser` module prepares a host for SSH user sessions. Its
`disable_systemd_user_session` deployment masks the systemd service of the
deployment user. As a result, systemd does not start a per-user manager for that
user.

The deployment reads the user ID from the `mdinfra.facts.server.UserID` fact. It
then masks `user@<uid>.service` through `mdinfra.operations.systemd.mask`. The
mask operation is idempotent, so running the deployment again does nothing.

### Login message

`mdinfra.deploys.motd.ensure()` installs a root-owned hook in
`/etc/update-motd.d`. The hook prints `/var/cache/mdinfra/motd`, or prints
nothing if it cannot read that file. The `mdinfra` account owns the cache
directory, not the executable hook. If root starts the hook, it reads the cache
as `mdinfra`, so a link in that directory cannot grant root read access.
Override `templates/motd.j2` to change the message.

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
script passes its arguments to the command unchanged. Both operations use sudo.
An omitted or empty alias mapping installs no scripts.

### Firewall context

`mdinfra.firewall.Firewall` collects network requirements for one host. Create
it inside your deployment function. Entering the context schedules a baseline
policy before the operations in the body. Exiting schedules the complete policy.
These are normal Pyinfra operations, with normal ordering and dry-run output.

```python
from pyinfra.api.deploy import deploy
from mdinfra.firewall import Firewall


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
Deployments own their templates, helper scripts, and service units. The firewall
collects their fragments without knowing which services use them. The read-only
`firewall.enforce_entire_ruleset` property tells deployments whether policy
application flushes tables owned by other tools.

Use `firewall.after_apply("application/restore", restore)` to register a
callback that schedules Pyinfra operations after the complete policy applies.
The firewall calls `restore()` during finalisation, not during remote execution.
Its operations inherit an `_if` condition that requires successful application.
Do not replace that condition in the callback. Repeating the same name and
callback has no effect. A different callback under the same name fails.

The context owns every `*.nft` file in `/etc/nftables/include.d`. It removes
files that the complete plan does not use. Put manually maintained rules in
`/etc/nftables/local.d`. Both directories load only in the complete policy.
Declare every service requirement on each run. Omitting a requirement removes
it. The standalone deployment's `enforce_include_dir` and `autoreload` switches
do not change the context's ownership or its two mandatory policy applications.

Finalisation writes the complete-policy files in one Pyinfra operation named
`Write the complete firewall configuration`. Each file keeps its own content
comparison, ownership, permissions, and `--diff` output. Dry runs render every
file and show all file diffs. Unchanged files are not uploaded. A failed write
stops the batch and prevents complete-policy application and callbacks. Earlier
writes remain on disk. Baseline and service-unit writes remain separate from
this batch, as do policy validation and application.

The host stores the scaffold once, in `/etc/nftables/baseline.nft`. With default
settings, `/etc/nftables/ruleset.nft` contains only these nftables includes:

```nft
include "./baseline.nft"
include "./local.d/*.nft"
include "./include.d/*.nft"
```

Non-default interface, outgoing, or ICMP settings add small overrides before the
rule directories load. The scaffold is not expanded again. The baseline's
management and outgoing defaults follow the extension chains, so they do not
bypass SSH source tracking or explicit service rules.

On context entry, `/run/nftables/active.nft` selects the baseline. At the end,
the deploy copies the complete policy and its include directories to a private
snapshot under `/var/lib/mdinfra-nftables`. It validates and applies that copy.
Only then does it switch `/var/lib/mdinfra-nftables/current` to the new copy and
select it for service restarts. Both policies replace the managed tables in one
nftables transaction.

A failure, including an ignored service error, prevents publication. After a
failure following baseline activation, service restarts keep loading the
baseline. A reboot clears the runtime selector. The service then loads the last
complete snapshot that nftables accepted, or the baseline if none exists. A
Python exception in the context body prevents finalisation. It does not undo
previously scheduled operations.

For local rules and template overrides, use `./` include paths relative to the
policy root. Keep included files under `local.d` or `include.d`. Replace old
absolute includes such as `/etc/nftables/baseline.nft` with `./baseline.nft`. An
absolute include outside the snapshot still reads its original file, so it can
change what the service loads after reboot. Keep the baseline self-contained.

Every run temporarily removes service exceptions, even when all files match.
Expect interruptions to new service connections and guest forwarding. Both
policy applications still execute on an otherwise unchanged run. Stopping the
systemd unit leaves the current firewall active.

### nftables firewall

The `mdinfra.deploys.nftables` module manages the host firewall with nftables.
Its `ensure` deployment installs the `nftables` package if it is missing. It
leaves package upgrades to the host's package policy. It also writes the ruleset
and installs and starts a systemd unit that loads the ruleset before the network
comes up. The standalone deployment uses the same baseline, service unit, and
include wrapper as the firewall context. It queues a validated snapshot for the
unit to apply. An unchanged deploy compares the draft with the last accepted
snapshot, so the deploy can retry a previous failure even when no file needs
rewriting.

Move full-scaffold template overrides from `templates/nftables/ruleset.j2` to
`templates/nftables/baseline.j2`. Keep wrapper overrides in `ruleset.j2` and use
nftables includes to load the baseline and rule directories.

The deployment writes templates with Pyinfra's `files.template` operation, as do
libvirt and MOTD. The shared adapter resolves the source path and uses the same
Jinja loader for imports and includes. It searches `./templates` before the
package templates. nftables trims whitespace around Jinja blocks and preserves
trailing newlines. The operation reports file changes to control service
restarts. A change to the service unit also triggers a systemd daemon reload.

```python
from mdinfra.deploys import nftables

nftables.ensure(nftables={"openports": ["22/tcp SSH", "443/tcp HTTPS"]})
```

If existing deploy files rely on host data, update each call to pass the
relevant dict. Calls without arguments use defaults even when host data contain
configuration. Pass the mapping from your deploy file. You choose its path:

```python
from pyinfra import host
from mdinfra.deploys import nftables

nftables.ensure(nftables=host.data.nftables)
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
| `enforce_include_dir` | `false` | Remove unmanaged includes (see below). |
| `autoreload` | `true` | Restart for a changed or pending policy. |
| `boot_enabled` | `true` | Enable the unit at boot. |
| `table_name` | `"filter"` | The name of the managed table. |

Set `accept_incoming_proto41` to `true` to accept IPv6-in-IP from any source, or
to a source address or network to restrict it. Set `enforce_entire_ruleset` to
`true` to flush the whole ruleset on reload instead of only the managed table.

By default, the deployment preserves files in `/etc/nftables/include.d` that it
does not install. Set `enforce_include_dir` to `true` to remove unmanaged
`*.nft` files from that directory. This also removes rules installed by other
deployments. With `autoreload` enabled, removing an include restarts nftables.
Without enforcement, rules remain after their configuration entries are removed
or disabled. Remove those include files manually if needed.

With `autoreload` disabled, an already running unit does not apply a queued
snapshot until you reload or restart it. A reboot discards the queue. To apply
local edits without running the deploy, run
`sudo /usr/local/libexec/mdinfra-nftables-policy queue`, then run
`sudo systemctl reload nftables.service`. A reload without a queued snapshot
loads the selected policy, not the editable draft.

The `nftables.openports` list holds the ports to open. Each entry is
`port[/protocol[/interface]] [comment]`, where `protocol` is `tcp`, `udp`, a
family (`4` or `6`), both (`tcp4`), or empty for both protocols. Use numeric
ports from 1 to 65535. For a range, use `8000:8010` or `8000-8010`. IPv4 and
IPv6 rules use separate files and match packets in the same `inet` table.
Entries that produce the same filename are rejected.

When updating an existing standalone deploy, remove old family-specific includes
or enable `enforce_include_dir` for the migration. The standalone mode preserves
old filenames by default.

For example:

```python
nftables.ensure(
    nftables={
        "reject_instead_of_drop": True,
        "openports": [
            "22/tcp SSH",
            "80/tcp HTTP",
            "443/tcp HTTPS",
            "51820/udp WireGuard",
        ],
    },
)
```

### Validate firewall recovery on a disposable host

Use a Debian guest with a console and a snapshot you can restore. Do not run
this check on a production host. Deploy with `Firewall` and an explicit port
request. Verify that `nft list ruleset` shows the request and that
`/var/lib/mdinfra-nftables/current` points to a policy snapshot.

Add an invalid rule to `local.d` and run the same deploy again. The deploy must
fail, and the snapshot link must not change. Before reboot, restart nftables and
check that it still loads the baseline. Reboot through the console. The service
must load the previous complete policy, including the port request. Remove the
invalid rule and check that the next deploy succeeds.

For timing, run the same deployment again without changes. Time the whole
command. To measure the baseline window, schedule
`logger -t mdinfra-timing baseline` as the first operation inside the context.
Schedule `logger -t mdinfra-timing complete` from an `after_apply` callback.
Compare the timestamps with `journalctl -t mdinfra-timing -o short-monotonic`.
Repeat on the same guest with the same configuration.

### Mosh

The `mdinfra.deploys.mosh` module installs Mosh. If you pass an open firewall
context, it registers its UDP range. It does not write or apply firewall
configuration. Omit `firewall` or pass `None` to install Mosh without
registering firewall requirements.

```python
from mdinfra.deploys import mosh, syncthing
from mdinfra.firewall import Firewall

with Firewall() as firewall:
    mosh.ensure(firewall=firewall)
    syncthing.ensure(firewall=firewall)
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

Replace the old `table_name` and `input_chain_name` arguments with
`firewall=firewall`. Configure the table once on the context. Keep local Mosh
rule overrides in `templates/mosh/rule.j2`. Move overrides from
`templates/nftables/mosh.j2` back to that path. The firewall supplies the table
and input chain. Mosh supplies the range and source restriction.

### Syncthing

The `mdinfra.deploys.syncthing` module installs Syncthing. If you pass
`firewall=firewall` inside an open context, it registers TCP port 22000 for
synchronisation and UDP port 21027 for local discovery. Both ports apply to IPv4
and IPv6. Omit `firewall` or pass `None` to install Syncthing without
registering firewall requirements. It does not manage a Syncthing service.

The firewall provider renders these requests with its standard port template.

### libvirt daemon

The `mdinfra.deploys.libvirt` module installs libvirt with its network and
nwfilter drivers, plus `libvirt-clients` for network queries with `virsh`. Its
`ensure_daemon` deployment selects the nftables backend in
`/etc/libvirt/network.conf` and `/etc/libvirt/nwfilter.conf`. It preserves other
configuration in both files.

```python
from pyinfra import host
from mdinfra.deploys import libvirt
from mdinfra.firewall import Firewall

with Firewall(host.data.get("nftables", {})) as firewall:
    libvirt.ensure_daemon(host.data.get("libvirt", {}), firewall=firewall)
```

Pass the `libvirt` configuration dictionary explicitly. The deployment does not
read host data or import the nftables configuration model. Move settings from
`libvirt_daemon` into `libvirt.daemon`. Keep guest defaults under
`libvirt.libvirt-guests.defaults`.

The deployment installs the generic hook dispatcher and guest defaults from
`src/mdinfra/templates/libvirt`. If you pass an open firewall context, it
registers guest-bridge requirements. Omit `firewall` or pass `None` to skip this
registration and the libvirt-specific rules, hooks, and restoration units.
Package installation, backend selection, the generic dispatcher, and guest
defaults stay unchanged. The deployment does not receive table or chain names.

The libvirt deployment owns five integration templates under
`src/mdinfra/templates/libvirt`:

- `integration-with-nft.sh.j2` installs
  `/etc/libvirt/hooks/network.d/integration-with-nft`.
- `integrate-with-libvirt.nft.j2` installs
  `/etc/nftables/include.d/20-libvirt.nft`.
- `run-before-libvirtd.conf.j2` installs
  `/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf`.
- `restore-nftables.sh.j2` installs `/usr/local/sbin/restore-nftables`.
- `libvirt-nftables-restore.service.j2` installs
  `/etc/systemd/system/libvirt-nftables-restore.service`.

Keep local overrides for all libvirt templates in `templates/libvirt`. Move
overrides from `templates/nftables/libvirt` back to that directory.

The deployment links `/etc/libvirt/hooks/network` to `libvirt-hook.sh` in the
same directory. It replaces an existing link if the target differs. If the path
exists but is not a link, deployment preparation fails and leaves it unchanged.
Move an existing hook file aside before deployment, then merge any custom logic
into a helper in `/etc/libvirt/hooks/network.d`.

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

The dispatcher and network hook are executable. The helper has no `.sh`
extension because `run-parts` skips filenames that contain dots. The dispatcher
passes libvirt's arguments and network XML to each helper. The network hook adds
the bridge to the `libvirt_ifaces` set on `started` and removes it on `stopped`.
The forwarding rules delegate traffic on these interfaces to libvirt's own
firewall rules.

The deployment uses the firewall's rendering context for both rules and runtime
hooks. Replace the old `table_name` and `input_chain_name` arguments with
`firewall=firewall`. Configure the table once through
`Firewall({"table_name": "firewall"})`. Include-directory enforcement cannot
remove a registered libvirt rule. If you remove the registration, the next
complete plan removes its rule.

The systemd drop-in orders nftables before `libvirtd.service` and starts
`libvirt-nftables-restore.service` after nftables starts. The restoration
service also restarts when nftables restarts. `ReloadPropagatedFrom=` forwards
nftables reloads to the restoration service. Its `After=` ordering makes
recovery run after the firewall loads. This separate service avoids waiting for
libvirt from within nftables startup.

If `nftables.enforce_entire_ruleset` is `true`, the restoration service runs
`systemctl restart libvirtd.service` before bridge restoration. A daemon reload
keeps libvirt’s cached global-chain state and cannot rebuild deleted tables.
Restarting the daemon clears that cache and rebuilds rules for active networks.
The restoration service waits for the restart before restoring bridge
membership.

It does this on both start and reload. The post-apply callback restarts the same
restoration service after the complete policy applies. If the setting is
`false`, recovery only restores bridge membership.

The libvirt deployment owns this automation. The firewall unit does not refer to
libvirt, and the firewall context only exposes the full-flush setting.

The restoration script connects to `network:///system` with `virsh` and reads
live XML for each active network. It calls only `integration-with-nft` with
`started begin -`, not the dispatcher or other network hooks. The script does
not reload or restart libvirt or its networks. The restoration service owns the
conditional daemon restart, not the script. Guest traffic can be interrupted
between the firewall load and recovery.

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

The context explicitly starts or restarts bridge restoration after successful
application of the complete policy. Other direct loads with `nft -f` do not
trigger it. After such a load, run
`systemctl restart libvirt-nftables-restore.service` to run recovery. A failed
daemon restart or query marks the restoration service as failed. The existing
network helper logs nft failures without blocking libvirt. Running
`/usr/local/sbin/restore-nftables` alone restores only `libvirt_ifaces`, not
libvirt’s own firewall tables.

The restoration service does not require `libvirtd.service` through `Requires=`.
That dependency can stop the restoration service when it restarts the daemon.
The restart command starts libvirtd if it is inactive and waits for it to start.
This integration targets monolithic `libvirtd.service`, not modular
`virtnetworkd.service` installations. Guest networks are not stopped or
restarted. Use `enforce_entire_ruleset = False` to preserve libvirt’s tables and
avoid restarting the daemon after firewall application.

The libvirt deployment reloads systemd when either integration unit changes. It
registers a post-apply callback to run the same recovery after policy
application. Without full-ruleset enforcement, existing daemons can need a
maintenance restart to activate the selected backend and discover new hooks. The
baseline temporarily blocks new forwarded connections. The final policy restores
active bridge membership without restarting guest networks. Service restarts and
firewall changes can interrupt guest traffic.

## Legalese

It is released under the terms of the MIT Licence.
