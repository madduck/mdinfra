"""Install Docker with optional host-firewall integration."""

from __future__ import annotations

from gettext import gettext as _
from shlex import quote
from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, systemd

from ..constants import LIBEXEC_PATH, RUNTIME_PATH
from ..operations.files import ensure_directory, write_template
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile

if TYPE_CHECKING:
    from collections.abc import Callable

    from ..contexts.firewall import Firewall

_SYNC_UNIT = "docker-nftables-sync.service"
_RECOVER_UNIT = "docker-nftables-recover.service"
_UNIT_DIR = "/etc/systemd/system"
_LIBEXEC = LIBEXEC_PATH / "docker"
_SYNC_TOOL = _LIBEXEC / "sync-nftables"
_RUNTIME = RUNTIME_PATH / "docker"


@deploy("docker")
def ensure(firewall: Firewall | None = None) -> None:
    """Install Docker Engine and Compose and optionally allow Docker bridges.

    The host firewall accepts bridge input and delegates forwarding to Docker.
    The firewall context installs Docker's drop-in for ``nftables.service``.
    The integration discovers bridge names from the local daemon and restores
    the interface set after policy application. If nftables flushes the whole
    ruleset, restart Docker when it is running so it recreates its own tables.

    Args:
        firewall: Open firewall context. If omitted, only install the packages.
    """
    if firewall is not None:
        firewall.register_fragment(
            "docker", template="docker/integrate-with-docker.nft.j2", priority=20
        )
        callback = (
            _recover_after_apply
            if firewall.enforce_entire_ruleset
            else _sync_after_apply
        )
        firewall.after_apply("docker/sync", callback)
    apt.packages(
        name=_("Install Docker Engine and Compose"),
        packages=["docker-compose", "docker.io"],
        _sudo=True,
    )
    if firewall is not None:
        _install_firewall_integration(firewall)


def _install_firewall_integration(firewall: Firewall) -> None:
    docker_drop_in = f"{_UNIT_DIR}/docker.service.d"
    for path in (str(_LIBEXEC), docker_drop_in):
        ensure_directory(path)
    write_template(
        ManagedFile(
            str(_SYNC_TOOL),
            "docker/sync-nftables.sh.j2",
            {
                **firewall.template_context,
                "shell_quote": quote,
                "lock_path": _RUNTIME / "nftables.lock",
            },
            "0755",
            "root",
            "root",
            insert_after_line=1,
        ),
        sudo=True,
    )
    full_flush = firewall.enforce_entire_ruleset
    unit_context = {
        "sync_tool": _SYNC_TOOL,
        "runtime_directory": _RUNTIME.relative_to("/run"),
    }
    firewall.register_service_drop_in(
        "docker-nftables-sync.conf",
        template="docker/sync-wanted.conf.j2",
        context={**unit_context, "full_flush": full_flush},
    )
    units = (
        (f"{_UNIT_DIR}/{_SYNC_UNIT}", f"{_SYNC_UNIT}.j2", full_flush),
        (f"{_UNIT_DIR}/{_RECOVER_UNIT}", f"{_RECOVER_UNIT}.j2", full_flush),
        (f"{docker_drop_in}/docker-nftables-sync.conf", "sync-wanted.conf.j2", False),
    )
    writes = (
        write_template(
            ManagedFile(
                path,
                f"docker/{template}",
                {**unit_context, "full_flush": flush},
                "0644",
                "root",
                "root",
            ),
            sudo=True,
            trim=True,
        )
        for path, template, flush in units
    )
    reload_if_changed(
        *writes,
        name=_("Load the Docker firewall integration units"),
    )


def _sync_after_apply(policy_loaded: Callable[[], bool]) -> None:
    systemd.service(
        name=_("Sync Docker bridge interfaces after firewall application"),
        service=_SYNC_UNIT,
        running=True,
        restarted=True,
        _if=policy_loaded,
        _sudo=True,
    )


def _recover_after_apply(policy_loaded: Callable[[], bool]) -> None:
    systemd.service(
        name=_("Recreate Docker firewall rules after a full ruleset flush"),
        service=_RECOVER_UNIT,
        running=True,
        restarted=True,
        _if=policy_loaded,
        _sudo=True,
    )
