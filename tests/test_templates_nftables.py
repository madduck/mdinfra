"""Tests for the rendered nftables templates."""

from __future__ import annotations

from mdinfra.nftables import NftablesConfig, bootstrap_files
from tests import template_env


def _ruleset(**data: object) -> str:
    """Expand the native baseline include for structural policy assertions."""
    config = NftablesConfig.from_host_data(data)
    baseline = template_env.get_template("nftables/baseline.j2").render(
        config=config.baseline
    )
    return (
        template_env.get_template("nftables/ruleset.j2")
        .render(config=config)
        .replace('include "./baseline.nft"', baseline)
    )


def test_ruleset_has_the_three_filter_hooks() -> None:
    """The scaffold hooks input, output, and forward into the filter table."""
    rendered = _ruleset()

    assert "table inet filter {" in rendered
    for hook in ("input", "output", "forward"):
        assert f"chain {hook} {{" in rendered
        assert f"type filter hook {hook} priority filter - 1; policy drop;" in rendered
        assert f"jump {hook}_pre" in rendered
        assert f"jump {hook}_new" in rendered
        assert f"jump {hook}_related" in rendered


def test_ruleset_uses_the_configured_table_name() -> None:
    """The table name comes from host data."""
    assert "table inet firewall {" in _ruleset(table_name="firewall")


def test_ruleset_dispatches_on_connection_state() -> None:
    """The hooks dispatch on the connection-tracking state."""
    rendered = _ruleset()

    assert "ct state vmap {" in rendered
    assert "invalid    : jump invalid_policy," in rendered
    assert "established: accept," in rendered
    assert "goto drop_policy" in rendered


def test_ruleset_excludes_unwalled_interfaces() -> None:
    """The unwalled interfaces are bypassed in each hook."""
    rendered = _ruleset(unwalled_ifaces=["lo", "eth0"])

    assert "add element inet filter local_ifaces { lo,eth0 }" in rendered
    assert (
        'iifname @local_ifaces accept comment "Interface excluded from filtering"'
        in rendered
    )


def test_ruleset_drops_by_default() -> None:
    """By default unwanted packets are dropped."""
    rendered = _ruleset()

    assert "counter drop" in rendered
    assert "counter reject" not in rendered


def test_ruleset_can_reject_instead_of_drop() -> None:
    """Rejecting replaces the drop verdicts."""
    rendered = _ruleset(reject_instead_of_drop=True)

    assert (
        rendered.count('counter reject comment "Be a little more friendly than drop"')
        == 2
    )
    assert "counter drop" not in rendered


def test_ruleset_default_icmp_policy() -> None:
    """The default ICMP policy accepts neighbour discovery and echo requests."""
    rendered = _ruleset()

    assert "nd-neighbor-solicit" in rendered
    assert "icmp type echo-request meter pings" in rendered
    assert "meta l4proto icmp counter accept" in rendered


def test_ruleset_accept_all_icmp() -> None:
    """Accept-all-ICMP rate-limits nothing but accepts everything."""
    rendered = _ruleset(accept_all_icmp=True)

    assert "limit rate over 2/second" in rendered
    assert "meta l4proto icmpv6 counter accept" in rendered


def test_ruleset_includes_the_rule_directories() -> None:
    """The scaffold includes both the local and generated rule directories."""
    rendered = _ruleset()

    assert 'include "./local.d/*.nft"' in rendered
    assert 'include "./include.d/*.nft"' in rendered


def test_ruleset_output_fallback_accepts_by_default() -> None:
    """Outgoing traffic falls back to acceptance after extension rules."""
    assert "chain output_policy {\n        accept\n    }" in _ruleset()


def test_ruleset_clears_output_fallback_when_output_filtered() -> None:
    """Filtering output removes the baseline's outgoing fallback."""
    rendered = _ruleset(accept_output=False)
    assert "flush chain inet filter output_policy" in rendered
    assert rendered.index("chain output_policy {") < rendered.index(
        "flush chain inet filter output_policy"
    )


def test_flush_only_manages_the_table_by_default() -> None:
    """Preserve other families' tables, even when they have the same name."""
    rendered = template_env.get_template("nftables/flush.j2").render(
        config=NftablesConfig.from_host_data({"table_name": "filter"}),
    )

    assert [line for line in rendered.splitlines() if not line.startswith("#")] == [
        "table inet filter",
        "delete table inet filter",
    ]


def test_flush_can_enforce_the_entire_ruleset() -> None:
    """Enforcing the entire ruleset flushes everything."""
    rendered = template_env.get_template("nftables/flush.j2").render(
        config=NftablesConfig.from_host_data({"enforce_entire_ruleset": True}),
    )

    assert "flush ruleset" in rendered
    assert "delete table inet filter" not in rendered


def test_proto41_without_source() -> None:
    """Without a source restriction the rule accepts from anywhere."""
    rendered = template_env.get_template("nftables/proto41.j2").render(
        config=NftablesConfig.from_host_data({"accept_incoming_proto41": True}),
    )

    assert "add rule inet filter input_pre \\\n    meta l4proto ipv6 accept" in rendered


def test_proto41_with_source() -> None:
    """A string value restricts the source."""
    rendered = template_env.get_template("nftables/proto41.j2").render(
        config=NftablesConfig.from_host_data(
            {"accept_incoming_proto41": "192.0.2.0/24"}
        ),
    )

    assert "input_pre ip saddr 192.0.2.0/24" in rendered


def test_ssh_rule_only_accepts_connections() -> None:
    """The SSH rule does not own service-specific source tracking."""
    rendered = template_env.get_template("nftables/ssh.j2").render(
        config=NftablesConfig.from_host_data({})
    )

    assert (
        'tcp flags syn tcp dport 22 counter accept comment "SSH connections"'
        in rendered
    )
    assert "recent_ssh_connections" not in rendered
    assert "update @" not in rendered


def test_accounting_table() -> None:
    """The accounting table counts packets in and out."""
    rendered = template_env.get_template("nftables/accounting.j2").render(
        config=NftablesConfig.from_host_data({})
    )

    assert "table inet accounting" in rendered
    assert "counter name counter_in" in rendered
    assert "counter name counter_out" in rendered


def test_service_loads_before_network() -> None:
    """The unit loads the ruleset before the network comes up."""
    _, policy, unit = bootstrap_files(NftablesConfig())
    rendered = template_env.get_template(unit.template).render(**unit.context)
    helper = template_env.get_template(policy.template).render(**policy.context)

    assert "Before=network-pre.target shutdown.target" in rendered
    assert rendered.count("ExecStart=") == 1
    assert "RuntimeDirectory=mdinfra/nftables" in rendered
    assert "RuntimeDirectoryPreserve=yes" not in rendered
    assert "RequiresMountsFor=/var/lib/mdinfra/nftables" in rendered
    assert f"ExecStart={policy.path} start" in rendered
    assert f"ExecReload={policy.path} load" in rendered
    assert "source=/etc/mdinfra/nftables\n" in helper
    assert "state=/var/lib/mdinfra/nftables\n" in helper
    assert "runtime=/run/mdinfra/nftables\n" in helper
    assert "ExecStop=" not in rendered
    ruleset = _ruleset()
    assert ruleset.index("delete table inet filter") < ruleset.index(
        "table inet filter {"
    )


def test_rule_template_records_the_name() -> None:
    """A generated rule file names its source rule."""
    from mdinfra.nftables import DportRule

    rule = DportRule(
        name="openport_tcp_22",
        proto="tcp",
        target="accept",
        addrfam="inet",
        table="filter",
        chain="input_new",
        dport="22",
    )
    rendered = template_env.get_template("nftables/rule.j2").render(rule=rule)

    assert "# rule: openport_tcp_22" in rendered
    assert "add rule inet filter input_new" in rendered
