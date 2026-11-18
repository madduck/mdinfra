"""The host stores one scaffold and a small include-based complete policy."""

from mdinfra.nftables import NftablesConfig, bootstrap_files, managed_files
from tests import template_env


def test_default_complete_policy_only_includes_baseline_and_rule_directories() -> None:
    """Use nftables includes instead of expanding the scaffold a second time."""
    rendered = template_env.get_template("nftables/ruleset.j2").render(
        config=NftablesConfig()
    )
    assert rendered.splitlines() == [
        'include "./baseline.nft"',
        'include "./local.d/*.nft"',
        'include "./include.d/*.nft"',
    ]


def test_baseline_defaults_follow_extension_chains() -> None:
    """Later SSH tracking and outgoing restrictions run before fallback accepts."""
    baseline = template_env.get_template("nftables/baseline.j2").render(
        config=NftablesConfig()
    )
    assert "include " not in baseline
    input_hook = baseline.split("chain input {", 1)[1].split("chain input_pre", 1)[0]
    assert input_hook.index("jump input_new") < input_hook.index("tcp dport 22")
    output_hook = baseline.split("chain output {", 1)[1].split("chain output_pre", 1)[0]
    assert output_hook.index("jump output_new") < output_hook.index(
        "jump output_policy"
    )
    assert "chain output_new {}" in baseline
    assert "chain output_policy {\n        accept\n    }" in baseline


def test_file_plan_installs_one_safe_baseline_and_a_wrapper() -> None:
    """Keep non-default complete-policy settings out of the baseline scaffold."""
    config = NftablesConfig(
        unwalled_ifaces=("lo", "eth0"), accept_all_icmp=True, accept_output=False
    )
    planned = {item.path: item for item in managed_files(config, ())}
    baseline_plan, helper, unit = bootstrap_files(config)
    assert planned[baseline_plan.path] == baseline_plan
    assert planned[helper.path] == helper
    assert planned[unit.path] == unit
    assert unit.context["config"] == config
    baseline_file = planned["/etc/nftables/baseline.nft"]
    baseline = template_env.get_template(baseline_file.template).render(
        **baseline_file.context
    )
    final_file = planned["/etc/nftables/ruleset.nft"]
    final = template_env.get_template(final_file.template).render(**final_file.context)
    assert "eth0" not in baseline
    assert "limit rate over" not in baseline
    assert "chain output_policy {\n        accept\n    }" in baseline
    assert "flush set inet filter local_ifaces" in final
    assert "add element inet filter local_ifaces { lo,eth0 }" in final
    assert "flush chain inet filter output_policy" in final
    assert "flush chain inet filter icmp_policy" in final
    assert "limit rate over" in final
    assert "type filter hook" not in final


def test_empty_unwalled_interfaces_only_flush_the_baseline_set() -> None:
    """Do not emit an invalid empty element addition."""
    rendered = template_env.get_template("nftables/ruleset.j2").render(
        config=NftablesConfig(unwalled_ifaces=())
    )
    assert "flush set inet filter local_ifaces" in rendered
    assert "add element" not in rendered
