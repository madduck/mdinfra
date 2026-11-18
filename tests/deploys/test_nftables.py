"""Tests for :mod:`mdinfra.deploys.nftables`."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.operations import files

from mdinfra.deploys import nftables
from mdinfra.nftables import NftablesConfig, build_openport_rules, managed_files
from tests import template_env

from .nftables_support import executed_commands as _commands
from .nftables_support import fake_state as _state

INCLUDE_DIR = "/etc/nftables/include.d"


def _ran(state: State, needle: str) -> bool:
    """Return whether any executed command contains the needle."""
    return any(needle in command for command in _commands(state))


def _contents() -> dict[str, str]:
    """Return the expected files for the default test configuration."""
    config = NftablesConfig()
    return {
        managed.path: template_env.get_template(managed.template).render(
            **managed.context
        )
        for managed in managed_files(config, build_openport_rules(config))
    }


@pytest.mark.parametrize("arguments", [{}, {"nftables": None}, {"nftables": {}}])
def test_ensure_uses_files_template(arguments: dict[str, Any]) -> None:
    """The deployment delegates rendering to the pyinfra template operation."""
    state = _state()
    with patch.object(files, "template", wraps=files.template) as template:
        add_deploy(state, nftables.ensure, **arguments)
        run_ops(state)

    assert template.call_count == len(_contents())
    assert {call.kwargs["dest"] for call in template.call_args_list} == set(_contents())


def test_ensure_writes_the_ruleset_and_enables_the_service() -> None:
    """The deployment installs the scaffold and starts the unit."""
    state = _state()
    add_deploy(state, nftables.ensure, nftables={"openports": ["22/tcp SSH"]})
    run_ops(state)

    assert _ran(state, "chmod 660 /etc/nftables/baseline.nft")
    assert _ran(state, "chmod 660 /etc/nftables/ruleset.nft")
    assert _ran(state, "mkdir -p /run/nftables")
    assert _ran(state, "/usr/local/libexec/mdinfra-nftables-policy queue")
    assert _ran(state, "chmod 660 /etc/nftables/include.d/00-accounting.nft")
    assert _ran(state, "chmod 660 /etc/nftables/include.d/20-ssh.nft")
    assert _ran(state, "chmod 660 /etc/nftables/include.d/50-openport_tcp_22.nft")
    assert _ran(state, "systemctl daemon-reload")
    assert _ran(state, "systemctl enable nftables.service")


def test_ensure_does_not_upgrade_an_installed_package() -> None:
    """Leave package upgrades to the host's package policy."""
    state = _state(installed=True)
    add_deploy(state, nftables.ensure)
    run_ops(state)

    assert not _ran(state, "install nftables")


def test_ensure_installs_proto41_when_configured() -> None:
    """The proto41 rule is installed when the argument enables it."""
    state = _state()
    add_deploy(state, nftables.ensure, nftables={"accept_incoming_proto41": True})
    run_ops(state)

    assert _ran(state, "chmod 660 /etc/nftables/include.d/10-proto41.nft")


def test_ensure_does_not_manage_mosh() -> None:
    """The separate mosh deployment owns its rule."""
    state = _state()
    add_deploy(state, nftables.ensure)
    run_ops(state)

    assert not _ran(state, "21-mosh.nft")


def test_ensure_skips_proto41_by_default() -> None:
    """The proto41 rule is absent unless the argument enables it."""
    state = _state()
    add_deploy(state, nftables.ensure)
    run_ops(state)

    assert not _ran(state, "10-proto41.nft")


@pytest.mark.parametrize("filename", ["99-stale.nft", "20-libvirt.nft", "21-mosh.nft"])
def test_ensure_removes_stale_include_files(filename: str) -> None:
    """Enforcement removes every include that the deployment does not manage."""
    state = _state(found=f"{INCLUDE_DIR}/{filename}")
    add_deploy(state, nftables.ensure, nftables={"enforce_include_dir": True})
    run_ops(state)

    removals = [cmd for cmd in _commands(state) if filename in cmd]
    assert removals
    assert any(cmd.startswith("rm -f ") for cmd in removals)


def test_ensure_keeps_managed_include_files() -> None:
    """Enforcement preserves files that the deployment manages."""
    state = _state(found=f"{INCLUDE_DIR}/20-ssh.nft")
    add_deploy(state, nftables.ensure, nftables={"enforce_include_dir": True})
    run_ops(state)

    assert not any(
        cmd.startswith("rm") and "20-ssh.nft" in cmd for cmd in _commands(state)
    )


@pytest.mark.parametrize("data", [{}, {"enforce_include_dir": False}])
@pytest.mark.parametrize(
    "filename", ["99-external.nft", "20-libvirt.nft", "21-mosh.nft"]
)
def test_ensure_keeps_unmanaged_includes(data: dict[str, Any], filename: str) -> None:
    """Without enforcement, the deployment preserves other include files."""
    state = _state(found=f"{INCLUDE_DIR}/{filename}")
    add_deploy(state, nftables.ensure, nftables=data)
    run_ops(state)

    assert not any(cmd.startswith("rm") and filename in cmd for cmd in _commands(state))
    assert not any(cmd.startswith("find ") for cmd in _commands(state))


def test_ensure_enforces_an_empty_include_directory() -> None:
    """Enforcement accepts an include directory without existing files."""
    state = _state()
    add_deploy(state, nftables.ensure, nftables={"enforce_include_dir": True})
    run_ops(state)

    assert not any(cmd.startswith("rm") for cmd in _commands(state))


def test_ensure_does_not_reload_when_content_matches() -> None:
    """When every managed file already matches, the unit is not reloaded."""
    state = _state(contents=_contents())
    add_deploy(state, nftables.ensure)
    run_ops(state)

    assert not _ran(state, "systemctl daemon-reload")
    assert not _ran(state, "systemctl restart nftables.service")
    assert _ran(state, "/usr/local/libexec/mdinfra-nftables-policy restart-pending")


@pytest.mark.parametrize("autoreload", [True, False])
def test_ensure_restarts_for_stale_removal_only_when_enabled(autoreload: bool) -> None:
    """Removing an include changes the live policy only when autoreload is on."""
    stale = f"{INCLUDE_DIR}/99-stale.nft"
    state = _state(found=stale, contents=_contents())
    add_deploy(
        state,
        nftables.ensure,
        nftables={"enforce_include_dir": True, "autoreload": autoreload},
    )
    run_ops(state)

    commands = _commands(state)
    assert f"rm -f {stale}" in commands
    restart = "systemctl restart nftables.service"
    if autoreload:
        assert commands.index(f"rm -f {stale}") < commands.index(restart)
    else:
        assert restart not in commands


def test_ensure_restarts_for_a_changed_rule_without_daemon_reload() -> None:
    """A rule change restarts nftables but does not reload systemd units."""
    contents = _contents()
    contents[f"{INCLUDE_DIR}/20-ssh.nft"] = "# old rule\n"
    state = _state(contents=contents)
    add_deploy(state, nftables.ensure)
    run_ops(state)

    assert _ran(state, "systemctl restart nftables.service")
    assert not _ran(state, "systemctl daemon-reload")


def test_ensure_reloads_systemd_for_a_changed_unit() -> None:
    """A unit change reloads systemd and restarts nftables."""
    contents = _contents()
    contents["/etc/systemd/system/nftables.service"] = "# old unit\n"
    state = _state(contents=contents)
    add_deploy(state, nftables.ensure)
    run_ops(state)

    assert _ran(state, "systemctl daemon-reload")
    assert _ran(state, "systemctl restart nftables.service")


def test_ensure_does_not_restart_when_autoreload_is_disabled() -> None:
    """Disabling autoreload still installs files and reloads changed units."""
    state = _state()
    add_deploy(state, nftables.ensure, nftables={"autoreload": False})
    run_ops(state)

    assert _ran(state, "chmod 660 /etc/nftables/ruleset.nft")
    assert _ran(state, "systemctl daemon-reload")
    assert not _ran(state, "systemctl restart nftables.service")
    assert not _ran(state, "restart-pending")
