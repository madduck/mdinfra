"""Deployment that configures the host firewall with nftables.

The deployment reproduces the ruleset that the ``pktfilter`` Puppet module
built, rendered from Jinja templates instead of ERB. It keeps the same
structure: a filter scaffold that dispatches on connection-tracking state, a
set of built-in rules, and generated rules installed into ``include.d``.

The ``nftables`` argument holds the firewall settings, including the
``openports`` list of ports to open.
"""

from __future__ import annotations

from typing import Any

from pyinfra.api.deploy import deploy
from pyinfra.api.operation import OperationMeta
from pyinfra.context import host
from pyinfra.facts.files import FindFiles
from pyinfra.operations import apt, files
from pyinfra.operations import systemd as systemd_ops

from ..nftables import (
    INCLUDE_DIR,
    NFTABLES_DIR,
    RUNTIME_DIR,
    ManagedFile,
    NftablesConfig,
    build_openport_rules,
    managed_files,
)
from ..util import get_template_loader, get_template_path

#: The managed nftables directories, with their group and mode.
_DIRECTORIES: tuple[tuple[str, str, str], ...] = (
    (NFTABLES_DIR, "adm", "0770"),
    (f"{NFTABLES_DIR}/local.d", "adm", "0770"),
    (INCLUDE_DIR, "adm", "0770"),
    (RUNTIME_DIR, "root", "0755"),
)

_SERVICE = "nftables.service"


@deploy()
def ensure(nftables: dict[str, Any] | None = None) -> None:
    """Configure the host firewall with nftables.

    The deployment installs the ``nftables`` package, writes the ruleset
    baseline scaffold, include wrapper, and generated rules. It selects the
    complete policy through ``/run/nftables/active.nft`` and starts a systemd
    unit that loads the selected policy before the network comes up. It preserves
    unmanaged files in ``include.d`` unless ``nftables.enforce_include_dir`` is set.

    The ``files.template`` operation renders each managed file and reports
    changes. The unit restarts only when a managed file changes and
    ``nftables.autoreload`` is set.

    Args:
        nftables: Firewall settings, including the ports to open. Omitted or
            empty settings use the built-in defaults. Host data are not read.

    Example:

    .. code:: python

        from mdinfra.deploys import nftables

        nftables.ensure(nftables={"openports": ["22/tcp SSH"]})
    """
    config = NftablesConfig.from_host_data(nftables or {})
    rules = tuple(build_openport_rules(config))
    planned = managed_files(config, rules)

    apt.packages(name="Install nftables", packages="nftables", latest=True, _sudo=True)

    for path, group, mode in _DIRECTORIES:
        files.directory(
            name=f"Ensure {path} exists",
            path=path,
            user="root",
            group=group,
            mode=mode,
            _sudo=True,
        )

    changed = False
    unit_changed = False
    managed_paths: set[str] = set()

    for managed in planned:
        managed_paths.add(managed.path)
        result = _write(managed)
        changed = changed or result.will_change
        if managed.path.endswith(_SERVICE):
            unit_changed = unit_changed or result.will_change

    if config.enforce_include_dir:
        _remove_stale(managed_paths)

    selected = files.link(
        name="Select the complete firewall policy",
        path=f"{RUNTIME_DIR}/active.nft",
        target=f"{NFTABLES_DIR}/ruleset.nft",
        _sudo=True,
    )
    changed = changed or selected.will_change
    files.link(
        name="Remove the obsolete firewall selector",
        path=f"{NFTABLES_DIR}/active.nft",
        present=False,
        _sudo=True,
    )
    files.file(
        name="Remove the obsolete firewall candidate",
        path=f"{NFTABLES_DIR}/candidate.nft",
        present=False,
        _sudo=True,
    )
    systemd_ops.service(
        name="Manage the nftables service",
        service=_SERVICE,
        running=True,
        enabled=config.boot_enabled,
        restarted=changed and config.autoreload,
        daemon_reload=unit_changed,
        _sudo=True,
    )


def _write(managed: ManagedFile) -> OperationMeta:
    """Schedule a template write with the shared loader and file metadata."""
    # pyinfra opens src without consulting the Jinja loader.
    return files.template(
        name=f"Write {managed.path}",
        src=get_template_path(managed.template),
        dest=managed.path,
        user=managed.user,
        group=managed.group,
        mode=managed.mode,
        create_remote_dir=False,
        jinja_env_kwargs={
            "loader": get_template_loader(),
            "autoescape": False,
            "trim_blocks": True,
            "lstrip_blocks": True,
        },
        _sudo=True,
        **managed.context,
    )


def _remove_stale(managed_paths: set[str]) -> None:
    """Remove files from ``include.d`` that the deployment does not manage.

    Args:
        managed_paths: The paths the deployment installs this run.
    """
    existing = host.get_fact(FindFiles, path=INCLUDE_DIR, fname="*.nft") or []
    for path in existing:
        if path not in managed_paths:
            files.file(
                name=f"Remove stale {path}",
                path=path,
                present=False,
                _sudo=True,
            )
