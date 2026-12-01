"""Install Docker with optional host-firewall integration."""

from __future__ import annotations

import json
from gettext import gettext as _
from io import StringIO
from shlex import quote
from typing import TYPE_CHECKING

from pyinfra.api.deploy import deploy
from pyinfra.api.operation import operation
from pyinfra.context import host
from pyinfra.facts.files import File, FileContents
from pyinfra.operations import apt, files

from ..constants import LIBEXEC_PATH, RUNTIME_PATH
from ..operations.files import ensure_directory, write_template
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile

if TYPE_CHECKING:
    from collections.abc import Generator

    from pyinfra.api.command import PyinfraCommand

    from ..contexts.firewall import Firewall

_DAEMON_CONFIG = "/etc/docker/daemon.json"
_DAEMON_SETTINGS = {
    "iptables": False,
    "ip6tables": False,
    "ipv6": True,
    "firewall-backend": "nftables",
}
_SYNC_UNIT = "docker-nftables-sync.service"
_UNIT_DIR = "/etc/systemd/system"
_LIBEXEC = LIBEXEC_PATH / "docker"
_SYNC_TOOL = _LIBEXEC / "sync-nftables"
_RESTORE_TOOL = _LIBEXEC / "restore-nftables"
_RUNTIME = RUNTIME_PATH / "docker"


@deploy("docker")
def ensure(firewall: Firewall | None = None) -> None:
    """Install and configure Docker Engine and Compose.

    Enable IPv6, select the nftables backend, and disable Docker's own firewall
    rules. Keep other settings in daemon.json. The Docker Engine must support the
    nftables backend.

    The optional host firewall integration discovers Docker bridge names and
    restores the interface set after a firewall load. After a full ruleset
    flush, the callback restarts Docker if it is running.

    Args:
        firewall: Open firewall context. If omitted, skip host firewall integration.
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
    _configure_daemon(name=_("Configure the Docker daemon"), _sudo=True)
    if firewall is not None:
        _install_firewall_integration(firewall)


@operation(is_idempotent=True)
def _configure_daemon() -> Generator[PyinfraCommand]:
    lines: list[str] | None = host.get_fact(FileContents, path=_DAEMON_CONFIG)
    if lines is None:
        # FileContents also returns None if reading an existing file fails.
        if host.get_fact(File, path=_DAEMON_CONFIG) is not None:
            raise ValueError(
                _("Could not read {path} as JSON.").format(path=_DAEMON_CONFIG)
            )
        config: object = {}
    else:
        try:
            config = json.loads("\n".join(lines))
        except json.JSONDecodeError as error:
            raise ValueError(
                _("Invalid JSON in {path}: {error}").format(
                    path=_DAEMON_CONFIG, error=error
                )
            ) from error
    if not isinstance(config, dict):
        raise ValueError(
            _("Expected a JSON object in {path}.").format(path=_DAEMON_CONFIG)
        )

    if all(
        type(config.get(key)) is type(value) and config[key] == value
        for key, value in _DAEMON_SETTINGS.items()
    ):
        return
    config.update(_DAEMON_SETTINGS)
    yield from files.put._inner(
        src=StringIO(json.dumps(config, indent=2, ensure_ascii=False) + "\n"),
        dest=_DAEMON_CONFIG,
    )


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
