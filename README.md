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
prepares a host for a specific purpose. Deployments take configuration as
function arguments. They do not read `host.data`. For dict arguments, omitted
values, `None`, or empty dicts use the built-in defaults. Call a deployment
from a deploy file:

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

### Root configuration

The `mdinfra.deploys.rootconfig` module provides the `rootconfig` deployment.
It syncs a local directory to `/root` and installs command aliases:

```python
from pathlib import Path

from mdinfra.deploys.rootconfig import rootconfig

rootconfig(
    homedir=Path("root"),
    aliases={"ll": "ls -la", "journal": "journalctl -e"},
)
```

Both arguments are optional. If `homedir` points to a directory, including
through a symlink, the deployment copies its contents with `files.sync`.
It explicitly sets `delete=False` to preserve remote files absent locally.
If the path is missing or is not a directory, the deployment skips the sync.

Each entry in `aliases` creates a root-owned executable file in
`/usr/local/sbin` with mode `0755`. For example, `{"ll": "ls -la"}` creates
`/usr/local/sbin/ll` with these contents:

```sh
#!/bin/sh
exec ls -la "$@"
```

Use filenames as keys and trusted shell commands as values. The deployment
inserts command values as shell text without quoting or escaping them.
The script passes its arguments to the command unchanged. Both operations use
sudo. An omitted or empty alias mapping installs no scripts.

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
when `safety_22_hatch=True`, the default. It ignores both `local.d` and `include.d`.
It does not load configured open ports, SSH tracking, or other service exceptions.

Set `safety_22_hatch=False` only when you have another way to access the host.
The hatch applies to both baseline and complete policies, independently of
`accept_incoming_ssh`. Pass configuration explicitly, for example
`Firewall(host.data.get("nftables", {}))`. The context does not read inventory
configuration itself.

Each `allow_port` call registers an incoming TCP or UDP port or inclusive range.
The optional `source` and `interface` arguments restrict the match. Use a stable,
owner-qualified name. Repeating an identical request has no effect. Conflicting
requests, nested contexts, re-entry, and requests outside the body raise errors.

The context owns every `*.nft` file in `/etc/nftables/include.d`. It removes files
that the complete plan does not use. Put manually maintained rules in
`/etc/nftables/local.d`. Both directories load only in the complete policy.
Declare every service requirement on each run. Omitting a requirement removes it.
The standalone deployment's `enforce_include_dir` and `autoreload` switches do not
change the context's ownership or its two mandatory policy applications.

Both policies replace the managed tables in one nftables transaction. The
complete policy is validated and applied before it replaces the boot policy.
Until then, `/etc/nftables/ruleset.nft` contains only the baseline. A failed
operation, including an ignored service error, prevents final application.
After a failure following baseline activation, the baseline remains active and
loads on reboot. A Python exception in the body prevents finalisation. It does
not undo previously scheduled operations.

Every run temporarily removes service exceptions, even when all files match.
Expect interruptions to new service connections and guest forwarding. Both policy
applications still execute on an otherwise unchanged run. Stopping the systemd
unit leaves the current firewall active.

### nftables firewall

The `mdinfra.deploys.nftables` module manages the host firewall with
nftables. Its `ensure` deployment installs the `nftables` package, writes the
ruleset, and installs and starts a systemd unit that loads the ruleset before
the network comes up.

The deployment renders files with pyinfra’s `files.template` operation. The
Jinja loader searches `./templates` before the package templates. The deployment
uses `mdinfra.util.get_template_path` to resolve the path passed to
`files.template`, because pyinfra opens file paths without the loader.
Jinja uses the same loader for imports and includes.
The operation trims whitespace around Jinja blocks and preserves trailing
newlines. The operation reports file changes to control service restarts.
A change to the service unit also triggers a systemd daemon reload.

```python
from mdinfra.deploys import nftables

nftables.ensure(nftables={"openports": ["22/tcp SSH", "443/tcp HTTPS"]})
```

If existing deploy files rely on host data, update each call to pass the relevant
dict. Calls without arguments use defaults even when host data contain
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

| Key | Default | Meaning |
| --- | --- | --- |
| `unwalled_ifaces` | `["lo"]` | Interfaces that bypass filtering. |
| `accept_all_icmp` | `false` | Accept all ICMP after a rate limit. |
| `answer_icmp_echo` | `true` | Answer ICMP echo requests (ping). |
| `accept_incoming_proto41` | `false` | Accept IPv6-in-IP (see below). |
| `accept_incoming_ssh` | `true` | Accept SSH and track its sources. |
| `safety_22_hatch` | `true` | Always permit incoming TCP port 22. |
| `accept_output` | `true` | Accept outgoing traffic by default. |
| `reject_instead_of_drop` | `false` | Reject instead of drop. |
| `openports` | `[]` | Ports to open (see below). |
| `chain_priority` | `"filter - 1"` | Filter-chain hook priority. |
| `enforce_entire_ruleset` | `false` | Flush all tables on reload. |
| `enforce_include_dir` | `false` | Remove unmanaged includes (see below). |
| `autoreload` | `true` | Restart the unit on file changes. |
| `boot_enabled` | `true` | Enable the unit at boot. |
| `table_name` | `"filter"` | The name of the managed table. |

Set `accept_incoming_proto41` to `true` to accept IPv6-in-IP from any
source, or to a source address or network to restrict it. Set
`enforce_entire_ruleset` to `true` to flush the whole ruleset on reload
instead of only the managed table.

By default, the deployment preserves files in `/etc/nftables/include.d` that
it does not install. Set `enforce_include_dir` to `true` to remove unmanaged
`*.nft` files from that directory. This also removes rules installed by other
deployments. Without enforcement, rules remain after their configuration entries
are removed or disabled. Remove those include files manually if needed.

The `nftables.openports` list holds the ports to open. Each entry is
`port[/protocol[/interface]] [comment]`, where `protocol` is `tcp`, `udp`, a
family (`4` or `6`), both (`tcp4`), or empty for both protocols:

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

### mosh

The `mdinfra.deploys.mosh` module installs the `mosh` package and its firewall
rule. Run its `ensure` deployment after `nftables.ensure()`:

```python
from mdinfra.deploys import mosh, nftables

nftables.ensure()
mosh.ensure()
```

The deployment takes four arguments, independent of the nftables configuration:

| Argument | Default | Meaning |
| --- | --- | --- |
| `require_ssh_connection` | `True` | Accept only known SSH sources. |
| `table_name` | `"filter"` | The inet table to extend. |
| `input_chain_name` | `"input_new"` | The input chain to extend. |
| `portrange` | `(60000, 61000)` | Inclusive lower and upper UDP ports. |

By default, the rule accepts mosh traffic only from known SSH sources.
It declares the `recent_ssh_connections4` and `recent_ssh_connections6` sets
with a 30-second timeout. These declarations leave existing sets and their
contents unchanged. An SSH rule must populate the sets, such as the rule
installed by `nftables.ensure()` with `accept_incoming_ssh=True`.
The mosh deployment does not require or inspect that configuration.

To accept mosh traffic from any source, disable SSH filtering:

```python
mosh.ensure(
    require_ssh_connection=False,
    table_name="filter",
    input_chain_name="input_new",
    portrange=(62000, 62010),
)
```

This mode emits one UDP accept rule for both IP families. It does not declare
or reference the SSH sets. Its rule comment is `mosh` instead of
`mosh from known SSH sources`. The deployment configures the firewall range,
not the mosh server. Use matching ports when starting mosh sessions.

The configured table and input chain need a firewall scaffold that routes
incoming traffic to that chain. The deployment restarts nftables when its
rule changes. It does not use the nftables deployment's `autoreload` setting.
Keep `nftables.enforce_include_dir` set to `false` so that subsequent nftables
deployments preserve `/etc/nftables/include.d/21-mosh.nft`.

Replace `mosh.ensure(nftables=...)` calls with the individual arguments above.
Remove the old `nftables.mosh` option and call `mosh.ensure()` instead.
Move local template overrides from `templates/nftables/mosh.j2` to
`templates/mosh/rule.j2`. The template receives the four arguments directly,
not a firewall `config` object.

### Syncthing

The `mdinfra.deploys.syncthing` module installs the `syncthing` package and
firewall rules. It does not manage a Syncthing service. Run its `ensure`
deployment after the firewall deployment:

```python
from mdinfra.deploys import nftables, syncthing

nftables.ensure()
syncthing.ensure(input_new_chain="input_new", table_name="filter")
```

Both arguments are optional and use the defaults shown above. The deployment
writes `/etc/nftables/include.d/50-syncthing.nft` as `root:adm` with mode `0660`.
The include accepts TCP port 22000 for file synchronisation and UDP port 21027
for local discovery, for both IPv4 and IPv6. It extends the specified chain in
`table inet <table_name>`.

The table and chain must already form part of a firewall that routes incoming
traffic to that chain. The deployment restarts nftables only when its include
changes. Keep `nftables.enforce_include_dir` set to `false` to preserve the
Syncthing include on subsequent firewall deployments.

Local templates can override `templates/syncthing/rule.j2`. The template receives
`input_new_chain` and `table_name` directly.

### libvirt daemon

The `mdinfra.deploys.libvirt` module installs libvirt with its network
and nwfilter drivers, plus `libvirt-clients` for network queries with `virsh`.
Its `ensure_daemon` deployment selects the nftables backend in
`/etc/libvirt/network.conf` and `/etc/libvirt/nwfilter.conf`.
It preserves other configuration in both files.

```python
from pyinfra import host
from mdinfra.deploys import libvirt

libvirt.ensure_daemon(host.data.get("libvirt", {}))
```

Pass the `libvirt` configuration dictionary explicitly. The deployment does not
read host data or import the nftables configuration model. Move settings from
`libvirt_daemon` into `libvirt.daemon`. Keep guest defaults under
`libvirt.libvirt-guests.defaults`.

The deployment renders seven templates from `src/mdinfra/templates/libvirt`:

- `libvirt-hook.sh.j2` installs `/etc/libvirt/hooks/libvirt-hook.sh`.
- `integration-with-nft.sh.j2` installs
  `/etc/libvirt/hooks/network.d/integration-with-nft`.
- `integrate-with-libvirt.nft.j2` installs
  `/etc/nftables/include.d/20-libvirt.nft`.
- `run-before-libvirtd.conf.j2` installs
  `/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf`.
- `restore-nftables.sh.j2` installs `/usr/local/sbin/restore-nftables`.
- `libvirt-nftables-restore.service.j2` installs
  `/etc/systemd/system/libvirt-nftables-restore.service`.
- `libvirt-guests.local.j2` installs `/etc/default/libvirt-guests.local`.

The deployment links `/etc/libvirt/hooks/network` to `libvirt-hook.sh` in the
same directory. It replaces an existing link if the target differs. If the path
exists but is not a link, deployment preparation fails and leaves it unchanged.
Move an existing hook file aside before deployment, then merge any custom logic
into a helper in `/etc/libvirt/hooks/network.d`.

The deployment adds a managed block at the top of `/etc/default/libvirt-guests`
to source `/etc/default/libvirt-guests.local`. It preserves the rest of the main
file. Assignments later in the main file take precedence over the local defaults.

Set `libvirt.libvirt-guests.defaults` to a mapping of shell variable names to
values:

```python
libvirt.ensure_daemon(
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
commands in values do not expand. Use valid shell variable names as keys.
An omitted or empty mapping produces a local file without assignments.
The deployment installs this file as `root:root` with mode `0644`.

The dispatcher and network hook are executable. The helper has no `.sh`
extension because `run-parts` skips filenames that contain dots.
The dispatcher passes libvirt's arguments and network XML to each helper.
The network hook adds the bridge to the `libvirt_ifaces` set on `started` and
removes it on `stopped`. The forwarding rules delegate traffic on these
interfaces to libvirt's own firewall rules.

This integration needs an existing inet firewall table with `forward_pre` and
`drop_policy` chains, plus a chain for new incoming traffic. The scaffold from
`mdinfra.deploys.nftables` supplies these chains. The `table_name` argument defaults
to `filter`, and `input_chain_name` defaults to `input_new`. Both the hook and the
include use the supplied table name. Pass matching names for your firewall:

```python
libvirt.ensure_daemon(
    host.data.get("libvirt", {}),
    table_name="firewall",
    input_chain_name="incoming",
)
```

If you use `mdinfra.deploys.nftables`, keep `nftables.enforce_include_dir` set to
`false` so that it preserves the libvirt include.
The systemd drop-in orders nftables before `libvirtd.service` and starts
`libvirt-nftables-restore.service` after nftables starts. The restoration
service also restarts when nftables restarts. It waits until nftables and
any scheduled libvirt daemon starts finish before it queries active networks.
This separate service avoids waiting for libvirt from within nftables startup.

The restoration script connects to `network:///system` with `virsh` and reads
live XML for each active network. It calls only `integration-with-nft` with
`started begin -`, not the dispatcher or other network hooks. The script does
not restart libvirt or its networks. Restoration runs after nftables starts,
so guest traffic can be interrupted until the set is restored.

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

Direct ruleset loads with `nft -f` do not trigger the restoration service.
After a direct load, run `systemctl restart libvirt-nftables-restore.service`
to restore active bridges. A failed query marks the restoration service as
failed. The existing network helper logs nft failures without blocking libvirt.
This restores only `libvirt_ifaces`, not libvirt’s own firewall tables.

The deployment reloads systemd when either unit file changes. It does not restart
services or load the firewall include into the running ruleset.
During a maintenance window, load the nftables rules and restart the relevant
libvirt daemons to activate the backend and discover the new hooks.
If networks are already active, restart nftables or run the restoration service
after loading the firewall include.
Service restarts and firewall changes can interrupt guest traffic.

## Legalese

It is released under the terms of the MIT Licence.
