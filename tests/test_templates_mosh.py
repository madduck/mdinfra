"""Tests for Mosh-owned firewall rules and recent-SSH address sets."""

from __future__ import annotations

import pytest

from tests import template_env


@pytest.mark.parametrize("table_name", ["filter", "firewall"])
@pytest.mark.parametrize("input_chain_name", ["input_new", "incoming"])
@pytest.mark.parametrize("portrange", [(60000, 61000), (62000, 62010)])
def test_rule_opens_mosh_for_ssh_sources(
    table_name: str, input_chain_name: str, portrange: tuple[int, int]
) -> None:
    """Own source tracking without granting access to SSH."""
    rendered = template_env.get_template("mosh/rule.j2").render(
        require_ssh_connection=True,
        table_name=table_name,
        input_chain_name=input_chain_name,
        portrange=portrange,
    )

    assert f"table inet {table_name} {{" in rendered
    assert f"chain {input_chain_name} {{" in rendered
    for suffix, address_type, family in (
        (4, "ipv4_addr", "ip"),
        (6, "ipv6_addr", "ip6"),
    ):
        assert (
            f"set recent_ssh_connections{suffix} {{ type {address_type}; "
            "flags dynamic,timeout; timeout 30s; }"
        ) in rendered
        assert (
            f"update @recent_ssh_connections{suffix} {{ {family} saddr }}" in rendered
        )
    tracking = rendered.split("chain input_pre {", 1)[1].split("}", 1)[0]
    assert "ct state new tcp flags syn tcp dport 22" in tracking
    assert "accept" not in tracking
    ports = f"{portrange[0]}-{portrange[1]}"
    assert f"ip saddr @recent_ssh_connections4 udp dport {ports}" in rendered
    assert f"ip6 saddr @recent_ssh_connections6 udp dport {ports}" in rendered
    assert rendered.count('counter accept comment "mosh from known SSH sources"') == 2


@pytest.mark.parametrize("table_name", ["filter", "firewall"])
@pytest.mark.parametrize("input_chain_name", ["input_new", "incoming"])
@pytest.mark.parametrize("portrange", [(60000, 61000), (62000, 62010)])
def test_rule_opens_mosh_without_ssh(
    table_name: str, input_chain_name: str, portrange: tuple[int, int]
) -> None:
    """Accept UDP for both IP families without declaring or matching SSH sets."""
    rendered = template_env.get_template("mosh/rule.j2").render(
        require_ssh_connection=False,
        table_name=table_name,
        input_chain_name=input_chain_name,
        portrange=portrange,
    )

    assert f"table inet {table_name} {{" in rendered
    assert f"chain {input_chain_name} {{" in rendered
    assert (
        f'udp dport {portrange[0]}-{portrange[1]} counter accept comment "mosh"'
    ) in rendered
    assert rendered.count("counter accept") == 1
    assert "recent_ssh_connections" not in rendered
    assert "chain input_pre" not in rendered
    assert "saddr" not in rendered
    assert "known SSH sources" not in rendered
