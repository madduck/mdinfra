"""Tests for the Syncthing firewall template."""

import pytest

from tests import template_env


@pytest.mark.parametrize("table_name", ["filter", "firewall"])
@pytest.mark.parametrize("input_new_chain", ["input_new", "incoming"])
def test_rule_opens_syncthing_ports(table_name: str, input_new_chain: str) -> None:
    """Accept only TCP 22000 and UDP 21027 in the configured inet chain."""
    rendered = template_env.get_template("syncthing/rule.j2").render(
        table_name=table_name,
        input_new_chain=input_new_chain,
    )

    assert rendered.strip() == (
        f"table inet {table_name} {{\n"
        f"    chain {input_new_chain} {{\n"
        '        tcp dport 22000 counter accept comment "Syncthing sync"\n'
        '        udp dport 21027 counter accept comment "Syncthing discovery"\n'
        "    }\n"
        "}"
    )
