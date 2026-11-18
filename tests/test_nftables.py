"""Tests for :mod:`mdinfra.nftables`."""

from __future__ import annotations

import pytest

from mdinfra.nftables import (
    INCLUDE_DIR,
    NFTABLES_DIR,
    POLICY_TOOL,
    SERVICE_FILE,
    DportRule,
    NftablesConfig,
    build_openport_rules,
    managed_files,
    parse_openport,
)

# -- parse_openport ---------------------------------------------------------


def test_parse_openport_bare_port_opens_tcp_and_udp() -> None:
    """A bare port opens both TCP and UDP in both families."""
    parsed = parse_openport("22")

    assert parsed.port == "22"
    assert parsed.protocols == ("tcp", "udp")
    assert parsed.addrfam == "inet"
    assert parsed.interface is None
    assert parsed.comment is None


def test_parse_openport_accepts_protocol() -> None:
    """A protocol restricts the rule to one protocol."""
    assert parse_openport("22/tcp").protocols == ("tcp",)


def test_parse_openport_accepts_family() -> None:
    """An address family restricts the rule to that family."""
    assert parse_openport("22/tcp6").addrfam == "ip6"
    assert parse_openport("22/4").addrfam == "ip"
    assert parse_openport("22/6").addrfam == "ip6"


def test_parse_openport_accepts_interface_and_comment() -> None:
    """The interface and the comment are parsed separately."""
    parsed = parse_openport("22/udp/eth0 SSH access")

    assert parsed.protocols == ("udp",)
    assert parsed.addrfam == "inet"
    assert parsed.interface == "eth0"
    assert parsed.comment == "SSH access"


def test_parse_openport_rejects_too_many_fields() -> None:
    """More than three slash-separated fields is an error."""
    with pytest.raises(ValueError, match="cannot parse openport"):
        parse_openport("22/tcp/eth0/extra")


def test_parse_openport_rejects_unknown_protocol() -> None:
    """A protocol other than tcp or udp is an error."""
    with pytest.raises(ValueError, match="cannot parse openport"):
        parse_openport("22/sctp")


def test_parse_openport_rejects_unknown_family() -> None:
    """An address family other than 4 or 6 is an error."""
    with pytest.raises(ValueError, match="cannot parse openport"):
        parse_openport("22/5")


@pytest.mark.parametrize(
    "entry", ["/tcp", "https/tcp", "0/tcp", "99999/tcp", "90:80/tcp"]
)
def test_parse_openport_rejects_invalid_ports(entry: str) -> None:
    """Reject malformed, reversed and out-of-range ports before deployment."""
    with pytest.raises(ValueError, match="port"):
        parse_openport(entry)


@pytest.mark.parametrize("value", ["443/tcp", [443]])
def test_config_rejects_invalid_openports_collection(value: str | list[int]) -> None:
    """Require a list of entries instead of a string or a list of numbers."""
    with pytest.raises(ValueError, match="nftables.openports"):
        NftablesConfig.from_host_data({"openports": value})


@pytest.mark.parametrize("specifier", ["080-90", "80:90"])
def test_parse_openport_normalises_ranges(specifier: str) -> None:
    """Use one canonical port range for both supported separators."""
    assert parse_openport(f"{specifier}/tcp").port == "80:90"


# -- NftablesConfig ---------------------------------------------------------


def test_config_defaults() -> None:
    """Absent host data yields the documented defaults."""
    config = NftablesConfig.from_host_data({})

    assert config.unwalled_ifaces == ("lo",)
    assert config.accept_all_icmp is False
    assert config.answer_icmp_echo is True
    assert config.accept_incoming_proto41 is False
    assert config.accept_incoming_ssh is True
    assert config.safety_22_hatch is True
    assert config.accept_output is True
    assert config.reject_instead_of_drop is False
    assert config.openports == ()
    assert config.chain_priority == "filter - 1"
    assert config.enforce_entire_ruleset is False
    assert config.enforce_include_dir is False
    assert config.autoreload is True
    assert config.boot_enabled is True
    assert config.table_name == "filter"


def test_config_reads_host_data() -> None:
    """Host data overrides the defaults."""
    config = NftablesConfig.from_host_data(
        {
            "unwalled_ifaces": ["lo", "eth0"],
            "accept_all_icmp": True,
            "answer_icmp_echo": False,
            "accept_incoming_proto41": "192.0.2.0/24",
            "accept_incoming_ssh": False,
            "safety_22_hatch": False,
            "accept_output": False,
            "reject_instead_of_drop": True,
            "blocklisted_entries": ["192.0.2.1"],
            "openports": ["22"],
            "chain_priority": "filter",
            "enforce_entire_ruleset": True,
            "enforce_include_dir": True,
            "autoreload": False,
            "boot_enabled": False,
            "table_name": "firewall",
        }
    )

    assert config.unwalled_ifaces == ("lo", "eth0")
    assert config.accept_all_icmp is True
    assert config.answer_icmp_echo is False
    assert config.accept_incoming_proto41 == "192.0.2.0/24"
    assert config.accept_incoming_ssh is False
    assert config.safety_22_hatch is False
    assert config.accept_output is False
    assert config.reject_instead_of_drop is True
    assert config.blocklisted_entries == ("192.0.2.1",)
    assert config.openports == ("22",)
    assert config.chain_priority == "filter"
    assert config.enforce_entire_ruleset is True
    assert config.enforce_include_dir is True
    assert config.autoreload is False
    assert config.boot_enabled is False
    assert config.table_name == "firewall"


def test_config_rejects_unknown_key() -> None:
    """An unknown host-data key is an error."""
    with pytest.raises(ValueError, match="unknown nftables host data keys: bogus"):
        NftablesConfig.from_host_data({"bogus": True})


def test_config_rejects_non_boolean() -> None:
    """A boolean setting must be a boolean."""
    with pytest.raises(ValueError, match="nftables.accept_output must be a boolean"):
        NftablesConfig.from_host_data({"accept_output": "yes"})


def test_config_rejects_non_boolean_enforce_include_dir() -> None:
    """Include-directory enforcement requires a boolean value."""
    with pytest.raises(
        ValueError, match="nftables.enforce_include_dir must be a boolean"
    ):
        NftablesConfig.from_host_data({"enforce_include_dir": "yes"})


def test_config_rejects_old_mosh_option() -> None:
    """The mosh deployment replaces the old firewall option."""
    with pytest.raises(ValueError, match="unknown nftables host data keys: mosh"):
        NftablesConfig.from_host_data({"mosh": True})


def test_config_drop_verdict() -> None:
    """The verdict is ``reject`` only when configured to reject."""
    assert NftablesConfig.from_host_data({}).drop_verdict == "drop"
    assert (
        NftablesConfig.from_host_data({"reject_instead_of_drop": True}).drop_verdict
        == "reject"
    )


def test_config_proto41() -> None:
    """The proto41 helpers reflect the configured value."""
    off = NftablesConfig.from_host_data({})
    assert off.install_proto41 is False
    assert off.proto41_source is None

    on = NftablesConfig.from_host_data({"accept_incoming_proto41": True})
    assert on.install_proto41 is True
    assert on.proto41_source is None

    restricted = NftablesConfig.from_host_data(
        {"accept_incoming_proto41": "192.0.2.0/24"}
    )
    assert restricted.install_proto41 is True
    assert restricted.proto41_source == "192.0.2.0/24"


# -- DportRule --------------------------------------------------------------


def test_rule_filename_sanitises_the_name() -> None:
    """The file name is prefixed with the priority and sanitised."""
    rule = DportRule(
        name="Open Port: 22!",
        proto="tcp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="22",
        prio=5,
    )

    assert rule.filename == "05-open_port_22.nft"


def test_rule_command_minimal() -> None:
    """A rule without matches, interface, or comment is a single statement."""
    rule = DportRule(
        name="x",
        proto="udp",
        target="drop",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="53",
    )

    assert (
        rule.to_command()
        == "add rule inet filter input_new \\\n  udp dport 53 counter drop\n"
    )


def test_rule_command_full() -> None:
    """Interface, addresses, port range, and comment are all rendered."""
    rule = DportRule(
        name="x",
        proto="tcp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="1024:2048",
        saddr="192.0.2.0/24",
        daddr="198.51.100.1",
        interface="eth0",
        comment='say "hi"',
    )

    command = rule.to_command()
    assert "iifname eth0" in command
    assert "ip saddr 192.0.2.0/24" in command
    assert "ip daddr 198.51.100.1" in command
    assert "tcp dport 1024-2048" in command
    assert "tcp flags syn" in command
    assert "comment \"say ''hi''\"" in command


def test_rule_command_without_syn_for_non_tcp() -> None:
    """A non-TCP rule never matches the SYN flag."""
    rule = DportRule(
        name="x",
        proto="udp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="53",
        syn=True,
    )

    assert "tcp flags syn" not in rule.to_command()


def test_rule_command_no_syn_when_disabled() -> None:
    """A TCP rule can opt out of the SYN match."""
    rule = DportRule(
        name="x",
        proto="tcp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="22",
        syn=False,
    )

    assert "tcp flags syn" not in rule.to_command()


def test_rule_command_matches_a_named_set() -> None:
    """An address that names a set uses the table's family keyword."""
    rule = DportRule(
        name="x",
        proto="tcp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="22",
        saddr="@trusted",
    )

    assert "inet saddr @trusted" in rule.to_command()


def test_rule_rejects_family_mismatch() -> None:
    """A literal address of the wrong family is an error."""
    v4 = DportRule(
        name="x",
        proto="tcp",
        target="accept",
        addrfam="ip",
        table="filter",
        chain="input_new",
        dport="22",
        saddr="2001:db8::1",
    )
    with pytest.raises(ValueError, match="address family mismatch"):
        v4.to_command()

    v6 = DportRule(
        name="x",
        proto="tcp",
        target="accept",
        addrfam="ip6",
        table="filter",
        chain="input_new",
        dport="22",
        daddr="192.0.2.1",
    )
    with pytest.raises(ValueError, match="address family mismatch"):
        v6.to_command()


def test_rule_accepts_matching_ipv6_literal() -> None:
    """A literal IPv6 address is accepted in an ip6 table."""
    rule = DportRule(
        name="x",
        proto="tcp",
        target="accept",
        addrfam="ip6",
        table="filter",
        chain="input_new",
        dport="22",
        saddr="2001:db8::1",
    )

    assert "ip6 saddr 2001:db8::1" in rule.to_command()


def test_rule_accepts_inet_literal() -> None:
    """A literal address in an inet table uses the address's own family."""
    rule = DportRule(
        name="x",
        proto="tcp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="22",
        saddr="192.0.2.1",
    )

    assert "ip saddr 192.0.2.1" in rule.to_command()


# -- build_openport_rules ---------------------------------------------------


def test_build_openport_rules_expands_protocols() -> None:
    """Each protocol becomes its own rule with a stable name."""
    config = NftablesConfig.from_host_data({"openports": ["22"]})
    rules = build_openport_rules(config)

    assert [rule.name for rule in rules] == ["openport_tcp_22", "openport_udp_22"]
    assert all(rule.target == "accept" for rule in rules)
    assert all(rule.chain == "input_new" for rule in rules)


def test_build_openport_rules_uses_interface_in_the_name() -> None:
    """A per-interface entry records the interface in the rule name."""
    config = NftablesConfig.from_host_data({"openports": ["80/tcp/eth0 web"]})
    rules = build_openport_rules(config)

    assert rules[0].name == "openport_tcp_80@eth0"
    assert rules[0].interface == "eth0"
    assert rules[0].comment == "web"


# -- managed_files ----------------------------------------------------------


def test_family_specific_ports_target_the_inet_chain() -> None:
    """Keep IPv4 and IPv6 rules distinct inside the shared input chain."""
    config = NftablesConfig(openports=("443/tcp4", "443/tcp6"))
    rules = build_openport_rules(config)

    assert len({rule.filename for rule in rules}) == 2
    for rule, family in zip(rules, ("ipv4", "ipv6"), strict=True):
        command = rule.to_command()
        assert command.startswith("add rule inet filter input_new")
        assert f"meta nfproto {family}" in command


def test_file_plan_rejects_colliding_port_rules() -> None:
    """Do not silently overwrite a rule with the same destination path."""
    config = NftablesConfig(openports=("80/tcp/eth-0", "80/tcp/eth_0"))
    with pytest.raises(ValueError, match="Duplicate nftables file"):
        managed_files(config, build_openport_rules(config))


def test_managed_files_default_set() -> None:
    """The default plan holds the scaffold, accounting, and SSH rules."""
    config = NftablesConfig.from_host_data({})
    paths = [managed.path for managed in managed_files(config, ())]

    assert paths == [
        f"{NFTABLES_DIR}/baseline.nft",
        POLICY_TOOL,
        f"{NFTABLES_DIR}/ruleset.nft",
        f"{INCLUDE_DIR}/00-accounting.nft",
        f"{INCLUDE_DIR}/20-ssh.nft",
        SERVICE_FILE,
    ]


def test_managed_files_optional_rules() -> None:
    """The proto41 rule is optional and SSH can be disabled."""
    config = NftablesConfig.from_host_data(
        {"accept_incoming_proto41": True, "accept_incoming_ssh": False}
    )
    paths = [managed.path for managed in managed_files(config, ())]

    assert f"{INCLUDE_DIR}/10-proto41.nft" in paths
    assert f"{INCLUDE_DIR}/20-ssh.nft" not in paths


def test_managed_files_includes_generated_rules() -> None:
    """Generated rules are planned into include.d."""
    config = NftablesConfig.from_host_data({})
    rule = DportRule(
        name="openport_tcp_22",
        proto="tcp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="22",
    )

    managed = {m.path: m for m in managed_files(config, (rule,))}

    assert managed[f"{INCLUDE_DIR}/{rule.filename}"].template == "nftables/rule.j2"
