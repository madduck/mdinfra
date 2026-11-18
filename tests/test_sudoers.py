"""Test sudoers policy construction without a Pyinfra host."""

import pytest

from mdinfra.sudoers import (
    SudoConfig,
    builtin_fragments,
    quote_value,
    validate_fragment_name,
)


def test_builtins_use_a_unique_localhost_alias() -> None:
    """Keep one alias entry when the host is called localhost."""
    config = SudoConfig()
    assert builtin_fragments(
        config, hostname="localhost", username="automation", no_password_group=None
    ) == {
        "00-defaults": (
            "sudo/00-defaults.j2",
            {"config": config, "hostnames": ("localhost",)},
        ),
        "00-root_may_sudo": ("sudo/00-root_may_sudo.j2", {}),
        "01-mdinfra": ("sudo/01-mdinfra.j2", {"username": "automation"}),
        "README": ("sudo/README.j2", {}),
    }


def test_builtins_add_group_and_both_forms_of_hostname() -> None:
    """Use the requested group and match the full and short host names."""
    fragments = builtin_fragments(
        SudoConfig(),
        hostname="target.example.org",
        username="automation",
        no_password_group="operators",
    )
    assert fragments["00-defaults"][1]["hostnames"] == (
        "localhost",
        "target.example.org",
        "target",
    )
    assert fragments["00-sudogroup"] == ("sudo/00-sudogroup.j2", {"group": "operators"})


@pytest.mark.parametrize("name", ["00-sudogroup", "README", "../rule", "10-rule.conf"])
def test_rejects_reserved_and_unsafe_fragment_names(name: str) -> None:
    """Keep built-in names and names that sudo ignores out of extensions."""
    with pytest.raises(ValueError, match="Invalid or reserved sudoers fragment name"):
        validate_fragment_name(name)


def test_quote_value_escapes_quotes_and_backslashes() -> None:
    """Keep a value with a quote or backslash inside one sudoers string."""
    assert quote_value('"prompt" \\') == r'"\"prompt\" \\"'
