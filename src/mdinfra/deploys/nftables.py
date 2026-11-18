"""Deployment that configures the host firewall with nftables.

The deployment has the following structure: a filter scaffold that
dispatches on connection-tracking state, a set of built-in rules,
and generated rules installed into ``include.d``.

The ``nftables`` argument holds the firewall settings, including the
``openports`` list of ports to open.
"""

from __future__ import annotations

from typing import Any

from pyinfra.api.deploy import deploy
from pyinfra.operations import files
from pyinfra.operations import systemd as systemd_ops

from ..nftables import (
    NFTABLES_DIR,
    RUNTIME_DIR,
    SERVICE_FILE,
    SERVICE_NAME,
    NftablesConfig,
    build_openport_rules,
    managed_files,
)
from ..operations.nftables import install_support, remove_stale
from ..operations.templates import write_template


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

    install_support()

    changed = False
    unit_changed = False
    managed_paths: set[str] = set()

    for managed in planned:
        managed_paths.add(managed.path)
        result = write_template(managed, sudo=True, trim=True)
        changed = changed or result.will_change
        if managed.path == SERVICE_FILE:
            unit_changed = unit_changed or result.will_change

    if config.enforce_include_dir:
        removals = remove_stale(managed_paths)
        changed = changed or any(result.will_change for result in removals)

    selected = files.link(
        name="Select the complete firewall policy",
        path=f"{RUNTIME_DIR}/active.nft",
        target=f"{NFTABLES_DIR}/ruleset.nft",
        _sudo=True,
    )
    changed = changed or selected.will_change
    systemd_ops.service(
        name="Manage the nftables service",
        service=SERVICE_NAME,
        running=True,
        enabled=config.boot_enabled,
        restarted=changed and config.autoreload,
        daemon_reload=unit_changed,
        _sudo=True,
    )
