"""Tests for the mosh firewall template."""

from __future__ import annotations

import pytest

from mdinfra.nftables import NftablesConfig
from tests import template_env


@pytest.mark.parametrize("table_name", ["filter", "firewall"])
def test_rule_opens_mosh_for_ssh_sources(table_name: str) -> None:
    """Accept mosh only from recorded SSH sources in the configured table."""
    rendered = template_env.get_template("mosh/rule.j2").render(
        config=NftablesConfig(table_name=table_name)
    )

    assert f"table inet {table_name} {{" in rendered
    assert "chain input_new {" in rendered
    assert "ip saddr @recent_ssh_connections4 udp dport 60000-61000" in rendered
    assert "ip6 saddr @recent_ssh_connections6 udp dport 60000-61000" in rendered
