"""nftables rule and ruleset model.

This module holds the parts of the nftables deployment that are pure Python:
the host-data schema, the openport-grammar parser, and the builders that turn
host data into the context a Jinja template renders into an nftables ruleset.

Nothing here runs a command or touches a host. That keeps the logic testable
without a pyinfra state and keeps the templates free of branching beyond
presentation.

The model mirrors the ruleset that the ``pktfilter`` Puppet module generated.
The scaffolding, the built-in rules, and the generated rules all keep the same
shape, so an existing deployment keeps working after the move to pyinfra.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from gettext import gettext as _
from shlex import quote
from typing import Any, Literal, Mapping

AddressFamily = Literal["ip", "ip6", "inet"]
Protocol = Literal["tcp", "udp", "icmp"]

#: Matches the protocol and address family part of the openport grammar.
_PROTOFAM = re.compile(r"^(tcp|udp|)([46]?)$")

#: The address families the openport grammar accepts.
_ADDRESS_FAMILIES: dict[str, AddressFamily] = {"": "inet", "4": "ip", "6": "ip6"}

#: The protocols the openport grammar accepts; an empty protocol means both.
_PROTOCOLS: dict[str, tuple[Protocol, ...]] = {
    "": ("tcp", "udp"),
    "tcp": ("tcp",),
    "udp": ("udp",),
}

#: The default priority the filter chains hook at.
DEFAULT_CHAIN_PRIORITY = "filter - 1"

#: The default gateway interface, always excluded from filtering.
DEFAULT_UNWALLED_IFACES = ("lo",)


@dataclass(frozen=True)
class OpenPort:
    """A parsed entry from the ``nftables.openports`` host data.

    The grammar is ``<port>[/<protofam>[/<interface>]] [<comment>]``, where
    ``protofam`` is a protocol (``tcp`` or ``udp``), an address family
    (``4`` or ``6``), both, or empty. The existing ``pktfilter`` deployments
    use this grammar, so it is carried over unchanged.

    Attributes:
        port: The destination port, or a port range such as ``1024:2048``.
        protocols: The protocols to open the port for.
        addrfam: The address family to match.
        interface: The input interface to match, or ``None`` for any.
        comment: The rule comment, or ``None`` for none.
    """

    port: str
    protocols: tuple[Protocol, ...]
    addrfam: AddressFamily
    interface: str | None
    comment: str | None


@dataclass(frozen=True)
class DportRule:
    """A generated rule that matches a protocol and destination port.

    Attributes:
        name: The rule name, used for the include file name.
        proto: The protocol to match.
        target: The nftables verdict, for example ``accept`` or ``drop``.
        addrfam: The address family of the containing table.
        table: The table to add the rule to.
        chain: The chain to add the rule to.
        dport: The destination port, or a port range.
        saddr: The source address to match, or ``None`` for any.
        daddr: The destination address to match, or ``None`` for any.
        interface: The input interface to match, or ``None`` for any.
        comment: The rule comment, or ``None`` for none.
        prio: The rule priority; lower values sort first.
        syn: Match only TCP packets with the SYN flag set.
    """

    name: str
    proto: Protocol
    target: str
    addrfam: AddressFamily
    table: str
    chain: str
    dport: str
    saddr: str | None = None
    daddr: str | None = None
    interface: str | None = None
    comment: str | None = None
    prio: int = 50
    syn: bool = True

    @property
    def filename(self) -> str:
        """Return the include file name for this rule.

        The name is ``<prio>-<name>.nft``, with the rule name lowercased and
        any run of non-alphanumeric characters replaced by a single
        underscore, matching the Puppet module.
        """
        sanitised = _sanitise(self.name)
        return f"{self.prio:02d}-{sanitised}.nft"

    def to_command(self) -> str:
        """Return the nftables statement that adds this rule to its chain.

        Returns:
            A single ``add rule`` statement, ending in a newline.
        """
        parts: list[str] = []
        if self.interface:
            parts.append(f"iifname {self.interface}")
        if self.saddr:
            parts.append(f"{self._addr_keyword(self.saddr)} saddr {self.saddr}")
        if self.daddr:
            parts.append(f"{self._addr_keyword(self.daddr)} daddr {self.daddr}")

        proto = self.proto
        dport = self.dport.replace(":", "-")
        rule = f"{proto} dport {dport}"
        if proto == "tcp" and self.syn:
            rule += " tcp flags syn"
        rule += f" counter {self.target}"
        parts.append(rule)

        statement = f"add rule {self.addrfam} {self.table} {self.chain}"
        for part in parts:
            statement += f" \\\n  {part}"
        if self.comment:
            escaped = self.comment.replace('"', "''")
            statement += f' \\\n  comment "{escaped}"'
        return statement + "\n"

    def _addr_keyword(self, address: str) -> str:
        """Return the nftables keyword that matches an address.

        Args:
            address: An IP address, CIDR, or named set (prefixed with ``@``).

        Returns:
            ``ip`` or ``ip6`` for a literal address, or the table's address
            family for a named set.

        Raises:
            ValueError: If the address does not belong to the rule's address
                family.
        """
        if address.startswith("@"):
            return self.addrfam

        is_ipv6 = ":" in address
        family = "ip6" if is_ipv6 else "ip"
        expected = self.addrfam
        if expected == "ip" and is_ipv6:
            raise ValueError(f"address family mismatch: {expected} vs {address}")
        if expected == "ip6" and not is_ipv6:
            raise ValueError(f"address family mismatch: {expected} vs {address}")
        return family


@dataclass(frozen=True)
class NftablesConfig:
    """The parametrisation of the nftables deployment for one host.

    The values come from pyinfra host data. The attribute names match the
    parameters of the ``pktfilter`` Puppet module, so an existing host-data
    set keeps its meaning.

    Attributes:
        unwalled_ifaces: Interfaces whose traffic bypasses filtering.
        accept_all_icmp: Accept every ICMP packet after a rate limit, instead
            of only the ICMP types that filtering needs.
        answer_icmp_echo: Answer ICMP echo requests (ping).
        accept_incoming_proto41: Accept incoming IPv6-in-IP (protocol 41).
            ``True`` accepts from any source, a string restricts the source.
        accept_incoming_ssh: Install the built-in SSH source-tracking rule.
        safety_22_hatch: Always allow incoming TCP port 22, including on failure.
        accept_output: Accept all outgoing traffic by default.
        reject_instead_of_drop: Reject unwanted packets instead of dropping
            them, so the sender learns about the rejection.
        blocklisted_entries: Reserved for the blocklist, which is not yet
            implemented. Always empty for now.
        openports: Ports to open, in the ``openports`` grammar.
        chain_priority: The priority the filter chains hook at.
        enforce_entire_ruleset: Flush the whole ruleset on reload instead of
            only the managed table.
        enforce_include_dir: Remove unmanaged ``*.nft`` files from ``include.d``.
            Disabled by default to preserve files installed by other deployments.
        autoreload: Reload the ruleset when a file changes.
        boot_enabled: Enable the nftables service at boot.
        table_name: The name of the managed table.
    """

    unwalled_ifaces: tuple[str, ...] = DEFAULT_UNWALLED_IFACES
    accept_all_icmp: bool = False
    answer_icmp_echo: bool = True
    accept_incoming_proto41: bool | str = False
    accept_incoming_ssh: bool = True
    safety_22_hatch: bool = True
    accept_output: bool = True
    reject_instead_of_drop: bool = False
    blocklisted_entries: tuple[str, ...] = field(default_factory=tuple)
    openports: tuple[str, ...] = field(default_factory=tuple)
    chain_priority: str = DEFAULT_CHAIN_PRIORITY
    enforce_entire_ruleset: bool = False
    enforce_include_dir: bool = False
    autoreload: bool = True
    boot_enabled: bool = True
    table_name: str = "filter"

    @classmethod
    def from_host_data(cls, data: Mapping[str, Any]) -> NftablesConfig:
        """Build a configuration from pyinfra host data.

        Args:
            data: The ``nftables`` mapping from host data.

        Returns:
            The configuration for the host.

        Raises:
            ValueError: If a value has the wrong type or an unknown key is present.
        """
        known = {
            "unwalled_ifaces",
            "accept_all_icmp",
            "answer_icmp_echo",
            "accept_incoming_proto41",
            "accept_incoming_ssh",
            "safety_22_hatch",
            "accept_output",
            "reject_instead_of_drop",
            "blocklisted_entries",
            "openports",
            "chain_priority",
            "enforce_entire_ruleset",
            "enforce_include_dir",
            "autoreload",
            "boot_enabled",
            "table_name",
        }
        unknown = set(data) - known
        if unknown:
            names = ", ".join(sorted(unknown))
            raise ValueError(f"unknown nftables host data keys: {names}")

        ifaces = data.get("unwalled_ifaces", DEFAULT_UNWALLED_IFACES)
        accept_incoming_ssh = _as_bool(data, "accept_incoming_ssh", True)

        return cls(
            unwalled_ifaces=tuple(ifaces),
            accept_all_icmp=_as_bool(data, "accept_all_icmp", False),
            answer_icmp_echo=_as_bool(data, "answer_icmp_echo", True),
            accept_incoming_proto41=data.get("accept_incoming_proto41", False),
            accept_incoming_ssh=accept_incoming_ssh,
            safety_22_hatch=_as_bool(data, "safety_22_hatch", True),
            accept_output=_as_bool(data, "accept_output", True),
            reject_instead_of_drop=_as_bool(data, "reject_instead_of_drop", False),
            blocklisted_entries=tuple(data.get("blocklisted_entries", ())),
            openports=tuple(data.get("openports", ())),
            chain_priority=data.get("chain_priority", DEFAULT_CHAIN_PRIORITY),
            enforce_entire_ruleset=_as_bool(data, "enforce_entire_ruleset", False),
            enforce_include_dir=_as_bool(data, "enforce_include_dir", False),
            autoreload=_as_bool(data, "autoreload", True),
            boot_enabled=_as_bool(data, "boot_enabled", True),
            table_name=data.get("table_name", "filter"),
        )

    @property
    def baseline(self) -> NftablesConfig:
        """Return safe scaffold settings without complete-policy exceptions."""
        return replace(
            self,
            unwalled_ifaces=("lo",),
            accept_all_icmp=False,
            accept_output=True,
        )

    @property
    def drop_verdict(self) -> Literal["drop", "reject"]:
        """Return the verdict for unwanted packets."""
        return "reject" if self.reject_instead_of_drop else "drop"

    @property
    def proto41_source(self) -> str | None:
        """Return the source address for the proto41 rule, if restricted."""
        if isinstance(self.accept_incoming_proto41, str):
            return self.accept_incoming_proto41
        return None

    @property
    def install_proto41(self) -> bool:
        """Return whether the proto41 rule should be installed."""
        return bool(self.accept_incoming_proto41)


@dataclass(frozen=True)
class ManagedFile:
    """A file the deployment renders and installs.

    Attributes:
        path: The absolute path of the file on the host.
        template: The template name, relative to the ``templates`` directory.
        context: The variables to pass to the template.
        mode: The file mode.
        user: The file owner.
        group: The file group.
    """

    path: str
    template: str
    context: Mapping[str, Any]
    mode: str = "0660"
    user: str = "root"
    group: str = "adm"


#: The directory that holds the managed nftables configuration.
NFTABLES_DIR = "/etc/nftables"

#: The directory that holds the generated and built-in rules.
INCLUDE_DIR = f"{NFTABLES_DIR}/include.d"

#: The systemd unit file, placed in ``/etc`` so it shadows any packaged one.
SERVICE_FILE = "/etc/systemd/system/nftables.service"


def managed_files(
    config: NftablesConfig,
    rules: tuple[DportRule, ...] | list[DportRule],
    *,
    mosh: tuple[tuple[int, int], bool] | None = None,
    libvirt_bridges: tuple[str, ...] | None = None,
) -> tuple[ManagedFile, ...]:
    """Return the files the deployment installs for a host.

    The safe baseline scaffold comes first, followed by the complete-policy
    include wrapper, built-in rules, and generated rules. The service unit
    loads the policy selected by ``active.nft``.

    Args:
        config: The host configuration.
        rules: The generated rules.
        mosh: Optional UDP range and SSH source restriction.
        libvirt_bridges: Optional initial guest bridges. An empty tuple enables
            runtime integration without static bridge membership.

    Returns:
        The files to install, in install order.

    Raises:
        ValueError: If Mosh requires SSH tracking but the configuration disables it.
    """
    context: Mapping[str, Any] = {"config": config}
    files: list[ManagedFile] = [
        ManagedFile(
            f"{NFTABLES_DIR}/baseline.nft",
            "nftables/baseline.j2",
            {"config": config.baseline},
        ),
        ManagedFile(f"{NFTABLES_DIR}/ruleset.nft", "nftables/ruleset.j2", context),
        ManagedFile(
            f"{INCLUDE_DIR}/00-accounting.nft",
            "nftables/accounting.j2",
            context,
        ),
    ]

    if config.install_proto41:
        files.append(
            ManagedFile(f"{INCLUDE_DIR}/10-proto41.nft", "nftables/proto41.j2", context)
        )
    if config.accept_incoming_ssh:
        files.append(
            ManagedFile(f"{INCLUDE_DIR}/20-ssh.nft", "nftables/ssh.j2", context)
        )

    if mosh is not None:
        portrange, require_ssh_connection = mosh
        if require_ssh_connection and not config.accept_incoming_ssh:
            raise ValueError(_("Mosh requires SSH source tracking"))
        files.append(
            ManagedFile(
                f"{INCLUDE_DIR}/21-mosh.nft",
                "nftables/mosh.j2",
                {
                    "table_name": config.table_name,
                    "input_chain_name": "input_new",
                    "portrange": portrange,
                    "require_ssh_connection": require_ssh_connection,
                },
            )
        )

    if libvirt_bridges is not None:
        libvirt_context: Mapping[str, Any] = {
            "table_name": config.table_name,
            "input_chain_name": "input_new",
            "bridge_interfaces": libvirt_bridges,
            "shell_quote": quote,
            "nft_hook": quote("/etc/libvirt/hooks/network.d/integration-with-nft"),
        }
        for template, path, group, mode in (
            (
                "integrate-with-libvirt.nft.j2",
                f"{INCLUDE_DIR}/20-libvirt.nft",
                "adm",
                "0660",
            ),
            (
                "integration-with-nft.sh.j2",
                "/etc/libvirt/hooks/network.d/integration-with-nft",
                "root",
                "0755",
            ),
            (
                "restore-nftables.sh.j2",
                "/usr/local/sbin/restore-nftables",
                "root",
                "0755",
            ),
            (
                "libvirt-nftables-restore.service.j2",
                "/etc/systemd/system/libvirt-nftables-restore.service",
                "root",
                "0644",
            ),
            (
                "run-before-libvirtd.conf.j2",
                "/etc/systemd/system/nftables.service.d/run-before-libvirtd.conf",
                "root",
                "0644",
            ),
        ):
            files.append(
                ManagedFile(
                    path,
                    f"nftables/libvirt/{template}",
                    libvirt_context,
                    mode=mode,
                    group=group,
                )
            )

    for rule in rules:
        files.append(
            ManagedFile(
                f"{INCLUDE_DIR}/{rule.filename}",
                "nftables/rule.j2",
                {"rule": rule},
            )
        )

    files.append(
        ManagedFile(
            SERVICE_FILE,
            "nftables/nftables.service.j2",
            context,
            mode="0644",
            group="root",
        )
    )
    return tuple(files)


def parse_openport(entry: str) -> OpenPort:
    """Parse an entry in the ``openports`` grammar.

    The grammar is ``<port>[/<protofam>[/<interface>]] [<comment>]``. The
    ``protofam`` part is a protocol (``tcp`` or ``udp``), an address family
    (``4`` or ``6``), both combined (``tcp4``), or empty. An empty protocol
    opens both TCP and UDP; an empty family matches both.

    Args:
        entry: One entry, for example ``22/tcp "SSH"`` or ``80/6``.

    Returns:
        The parsed entry.

    Raises:
        ValueError: If the entry does not match the grammar.
    """
    spec, _, comment_text = entry.partition(" ")
    comment: str | None = comment_text or None

    fields = spec.split("/")
    if len(fields) > 3:
        raise ValueError(f"cannot parse openport: {entry!r}")
    port = fields[0]
    protofam = fields[1] if len(fields) > 1 else ""
    interface = fields[2] if len(fields) > 2 else ""

    match = _PROTOFAM.match(protofam)
    if match is None:
        raise ValueError(f"cannot parse openport: {entry!r}")
    protocols, family = match.groups()

    return OpenPort(
        port=port,
        protocols=_PROTOCOLS[protocols],
        addrfam=_ADDRESS_FAMILIES[family],
        interface=interface or None,
        comment=comment,
    )


def build_openport_rules(config: NftablesConfig) -> list[DportRule]:
    """Turn ``nftables.openports`` entries into input rules.

    Each entry expands to one rule per protocol it names. The rules feed the
    ``input_new`` chain with the ``accept`` target, matching the Puppet
    module's ``pktfilter::openports`` class.

    Args:
        config: The host configuration, whose ``openports`` entries are used.

    Returns:
        The generated rules, sorted by priority then name.
    """
    rules: list[DportRule] = []
    for entry in config.openports:
        parsed = parse_openport(entry)
        for proto in parsed.protocols:
            name = _openport_name(proto, parsed.port, parsed.interface)
            rules.append(
                DportRule(
                    name=name,
                    proto=proto,
                    target="accept",
                    addrfam=parsed.addrfam,
                    table=config.table_name,
                    chain="input_new",
                    dport=parsed.port,
                    interface=parsed.interface,
                    comment=parsed.comment or name,
                )
            )
    return sorted(rules, key=lambda rule: (rule.prio, rule.name))


def _openport_name(proto: Protocol, port: str, interface: str | None) -> str:
    """Return the rule name for a generated openport rule.

    Args:
        proto: The protocol the rule matches.
        port: The destination port.
        interface: The input interface, or ``None`` for any.

    Returns:
        A name such as ``openport_tcp_22`` or ``openport_tcp_22@eth0``.
    """
    name = f"openport_{proto}_{port}"
    if interface:
        name += f"@{interface}"
    return name


def _sanitise(name: str) -> str:
    """Return a file-name-safe version of a rule name.

    Args:
        name: The rule name.

    Returns:
        The lowercased name with each run of non-alphanumeric characters
        replaced by a single underscore.
    """
    out: list[str] = []
    for char in name.lower():
        if char.isalnum():
            out.append(char)
        elif out and out[-1] != "_":
            out.append("_")
    return "".join(out).strip("_")


def _as_bool(data: Mapping[str, Any], key: str, default: bool) -> bool:
    """Return a boolean host-data value, with a clear error on a wrong type.

    Args:
        data: The host-data mapping.
        key: The key to look up.
        default: The value to return when the key is absent.

    Returns:
        The boolean value.

    Raises:
        ValueError: If the value is present and not a boolean.
    """
    if key not in data:
        return default
    value = data[key]
    if not isinstance(value, bool):
        raise ValueError(f"nftables.{key} must be a boolean, got {value!r}")
    return value
