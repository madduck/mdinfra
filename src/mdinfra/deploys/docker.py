"""Install Docker with optional host-firewall integration."""

from __future__ import annotations

from gettext import gettext as _
from shlex import quote
from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, files

from ..constants import LIBEXEC_PATH, RUNTIME_PATH
from ..operations.files import ensure_directory, write_template
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile

if TYPE_CHECKING:
    from ..contexts.firewall import Firewall

_SYNC_UNIT = "docker-nftables-sync.service"
_UNIT_DIR = "/etc/systemd/system"
_LIBEXEC = LIBEXEC_PATH / "docker"
_SYNC_TOOL = _LIBEXEC / "sync-nftables"
_RESTORE_TOOL = _LIBEXEC / "restore-nftables"
_RUNTIME = RUNTIME_PATH / "docker"


@deploy("docker")
def ensure(firewall: Firewall | None = None) -> None:
    """Install Docker Engine and Compose and optionally allow Docker bridges.

    The host firewall accepts bridge input and delegates forwarding to Docker.
    The integration discovers bridge names from the local daemon and restores
    the interface set through a firewall reload callback. If nftables flushes the whole
    ruleset, restart Docker when it is running so it recreates its own tables.

    Args:
        firewall: Open firewall context. If omitted, only install the packages.
    """
    if firewall is not None:
        firewall.register_fragment(
            "docker", template="docker/integrate-with-docker.nft.j2", priority=20
        )
        firewall.on_reload("docker.service", callback=str(_RESTORE_TOOL))
    apt.packages(
        name=_("Install Docker Engine and Compose"),
        packages=["docker-compose", "docker.io"],
        _sudo=True,
    )
    if firewall is not None:
        _install_firewall_integration(firewall)


def _install_firewall_integration(firewall: Firewall) -> None:
    docker_drop_in = f"{_UNIT_DIR}/docker.service.d"
    for directory in (str(_LIBEXEC), docker_drop_in):
        ensure_directory(directory)
    context = {
        **firewall.template_context,
        "shell_quote": quote,
        "lock_path": _RUNTIME / "nftables.lock",
        "sync_unit": _SYNC_UNIT,
        "sync_tool": _SYNC_TOOL,
        "runtime_directory": _RUNTIME.relative_to("/run"),
    }
    for path, template in (
        (_SYNC_TOOL, "sync-nftables.sh.j2"),
        (_RESTORE_TOOL, "restore-nftables.sh.j2"),
    ):
        write_template(
            ManagedFile(
                str(path),
                f"docker/{template}",
                context,
                "0755",
                "root",
                "root",
                insert_after_line=1,
            ),
            sudo=True,
        )
    writes = (
        write_template(
            ManagedFile(path, f"docker/{template}", context, "0644", "root", "root"),
            sudo=True,
            trim=True,
        )
        for path, template in (
            (f"{_UNIT_DIR}/{_SYNC_UNIT}", f"{_SYNC_UNIT}.j2"),
            (f"{docker_drop_in}/docker-nftables-sync.conf", "sync-wanted.conf.j2"),
        )
    )
    removed = (
        files.file(name=f"Remove {path}", path=path, present=False, _sudo=True)
        for path in (
            f"{_UNIT_DIR}/nftables.service.d/docker-nftables-sync.conf",
            f"{_UNIT_DIR}/docker-nftables-recover.service",
        )
    )
    reload_if_changed(*writes, *removed, name=_("Load the Docker firewall units"))
