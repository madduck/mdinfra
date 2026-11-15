"""Collect host-local network requirements between two firewall applications."""

from __future__ import annotations

from collections.abc import Sequence
from gettext import gettext as _
from types import TracebackType
from typing import Any, Literal

from pyinfra.api.host import Host
from pyinfra.api.operation import OperationMeta
from pyinfra.context import ctx_host
from pyinfra.operations import apt, files, server, systemd
from pyinfra.operations.util import any_changed

from .deploys.nftables import _remove_stale, _write
from .nftables import (
    INCLUDE_DIR,
    NFTABLES_DIR,
    SERVICE_FILE,
    DportRule,
    ManagedFile,
    NftablesConfig,
    build_openport_rules,
    managed_files,
)


class Firewall:
    """Apply a safe baseline, collect requirements, then apply them together.

    Create one instance inside the deployment for each host. Configuration is
    passed explicitly, not read from inventory data. The context owns every
    ``*.nft`` file in ``include.d``. Local rules belong in ``local.d`` and load
    only with the complete policy. Both policy boundaries always execute.
    The complete policy includes the baseline at load time. ``active.nft``
    selects the baseline for boot until the complete policy applies successfully.

    Args:
        nftables: Firewall settings. The safety hatch defaults to TCP port 22.
            ``autoreload`` and ``enforce_include_dir`` control only the legacy
            standalone deployment, not this context.
    """

    def __init__(self, nftables: dict[str, Any] | None = None) -> None:
        """Initialise an empty plan from explicit firewall settings."""
        self._config = NftablesConfig.from_host_data(nftables or {})
        self._host: Host
        self._entered = False
        self._closed = False
        self._ports: dict[str, DportRule] = {}
        self._mosh: tuple[tuple[int, int], bool] | None = None
        self._libvirt: tuple[str, ...] | None = None

    def __enter__(self) -> Firewall:
        """Schedule the baseline before any operations in the context body."""
        if self._entered:
            raise RuntimeError(_("This firewall context was already entered"))
        current: Host = ctx_host.get()  # type: ignore[no-untyped-call]
        if getattr(current.data, "_mdinfra_firewall_active", False):
            raise RuntimeError(_("A firewall context is already active for this host"))
        self._host = current
        self._entered = True
        current.data._mdinfra_firewall_active = True
        try:
            with current.arguments(  # type: ignore[call-arg]
                _ignore_errors=False, _continue_on_error=False
            ):
                self._baseline()
        except BaseException:
            self._closed = True
            current.data._mdinfra_firewall_active = False
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Schedule complete configuration only after a successful body."""
        self._closed = True
        try:
            if exc_type is None:
                with self._host.arguments(  # type: ignore[call-arg]
                    _ignore_errors=False, _continue_on_error=False
                ):
                    self._finalise()
        finally:
            self._host.data._mdinfra_firewall_active = False

    def allow_port(
        self,
        name: str,
        *,
        port: int | tuple[int, int],
        protocol: Literal["tcp", "udp"],
        source: str | None = None,
        interface: str | None = None,
    ) -> None:
        """Register an incoming port or inclusive range for both IP families.

        Args:
            name: Stable owner-qualified identifier, such as ``syncthing/sync``.
            port: Destination port, or inclusive lower and upper ports.
            protocol: Transport protocol.
            source: Optional source address or network.
            interface: Optional incoming interface.

        Raises:
            RuntimeError: If the context is closed or belongs to another host.
            ValueError: If ports are invalid or an identifier has conflicting uses.
        """
        self._require_open()
        lower, upper = _port_range(port)
        if protocol not in ("tcp", "udp"):
            raise ValueError(_("The port protocol must be tcp or udp"))
        rule = DportRule(
            name=name,
            proto=protocol,
            target="accept",
            addrfam="inet",
            table=self._config.table_name,
            chain="input_new",
            dport=str(lower) if lower == upper else f"{lower}-{upper}",
            saddr=source,
            interface=interface,
            comment=name,
        )
        previous = self._ports.get(rule.filename)
        if previous is not None and previous != rule:
            raise ValueError(
                _("The firewall request has conflicting uses") + f": {name!r}"
            )
        self._ports[rule.filename] = rule

    def allow_mosh(
        self,
        *,
        portrange: tuple[int, int] = (60000, 61000),
        require_ssh_connection: bool = True,
    ) -> None:
        """Register Mosh access, optionally restricted to recent SSH sources.

        Args:
            portrange: Inclusive lower and upper UDP ports.
            require_ssh_connection: Require the firewall's SSH source tracking.

        Raises:
            RuntimeError: If the context is not open on this host.
            ValueError: If the range is invalid or requests conflict.
        """
        self._require_open()
        request = (_port_range(portrange), require_ssh_connection)
        if self._mosh is not None and self._mosh != request:
            raise ValueError(_("The Mosh firewall request has conflicting uses"))
        self._mosh = request

    def allow_libvirt(self, *, bridge_interfaces: Sequence[str] = ()) -> None:
        """Register guest-bridge access and runtime membership updates.

        Args:
            bridge_interfaces: Initial bridge names. Runtime hooks maintain
                membership and restoration discovers already active networks.

        Raises:
            RuntimeError: If the context is not open on this host.
            ValueError: If registrations disagree on the initial bridges.
        """
        self._require_open()
        bridges = tuple(sorted(set(bridge_interfaces)))
        if self._libvirt is not None and self._libvirt != bridges:
            raise ValueError(_("The libvirt firewall request has conflicting uses"))
        self._libvirt = bridges

    def _require_open(self) -> None:
        if not self._entered or self._closed:
            raise RuntimeError(_("The firewall context is closed"))
        if ctx_host.get() is not self._host:  # type: ignore[no-untyped-call]
            raise RuntimeError(_("The firewall context belongs to another host"))

    def _baseline(self) -> None:
        config = self._config.baseline
        apt.packages(name="Install nftables", packages="nftables", _sudo=True)
        for path in (NFTABLES_DIR, f"{NFTABLES_DIR}/local.d", INCLUDE_DIR):
            files.directory(
                name=f"Ensure {path} exists",
                path=path,
                user="root",
                group="adm",
                mode="0770",
                _sudo=True,
            )
        _write(
            ManagedFile(
                f"{NFTABLES_DIR}/baseline.nft",
                "nftables/baseline.j2",
                {"config": config},
            )
        )
        unit = _write(
            ManagedFile(
                SERVICE_FILE,
                "nftables/nftables.service.j2",
                {"config": config},
                mode="0644",
                group="root",
            )
        )
        server.shell(
            name="Validate and select the baseline firewall",
            commands=[
                f"/usr/sbin/nft --check -f {NFTABLES_DIR}/baseline.nft",
                _select_policy("baseline"),
            ],
            _sudo=True,
        )
        systemd.daemon_reload(
            name="Load the firewall unit", _if=any_changed(unit), _sudo=True
        )
        systemd.service(
            name="Apply the baseline firewall",
            service="nftables.service",
            running=True,
            restarted=True,
            enabled=self._config.boot_enabled,
            _sudo=True,
        )
        files.file(
            name="Remove the obsolete firewall candidate",
            path=f"{NFTABLES_DIR}/candidate.nft",
            present=False,
            _sudo=True,
        )

    def _finalise(self) -> None:
        config = self._config
        rules = [*build_openport_rules(config), *self._ports.values()]
        rules.sort(key=lambda rule: rule.filename)
        planned = managed_files(
            config, rules, mosh=self._mosh, libvirt_bridges=self._libvirt
        )
        if self._libvirt is not None:
            for path, group in (
                ("/etc/libvirt/hooks/network.d", "root"),
                ("/etc/systemd/system/nftables.service.d", "root"),
                ("/usr/local/sbin", "root"),
            ):
                files.directory(
                    name=f"Ensure {path} exists",
                    path=path,
                    user="root",
                    group=group,
                    mode="0755",
                    _sudo=True,
                )
        paths: set[str] = set()
        units: list[OperationMeta] = []
        for managed in planned:
            if managed.path in (SERVICE_FILE, f"{NFTABLES_DIR}/baseline.nft"):
                continue
            paths.add(managed.path)
            result = _write(managed)
            if managed.path.endswith((".service", "/run-before-libvirtd.conf")):
                units.append(result)
        _remove_stale(paths)
        if units:
            systemd.daemon_reload(
                name="Load the libvirt firewall integration units",
                _if=any_changed(*units),
                _sudo=True,
            )
        deployment_host = self._host

        def successful() -> bool:
            result = deployment_host.state.results[deployment_host]
            return result.error_ops == 0 and result.ignored_error_ops == 0

        applied = server.shell(
            name="Validate, apply, and persist the complete firewall",
            commands=[
                f"/usr/sbin/nft --check -f {NFTABLES_DIR}/ruleset.nft",
                f"/usr/sbin/nft -f {NFTABLES_DIR}/ruleset.nft",
                _select_policy("ruleset"),
            ],
            _if=successful,
            _sudo=True,
        )
        if self._libvirt is not None:
            systemd.service(
                name="Restore active libvirt bridges after firewall replacement",
                service="libvirt-nftables-restore.service",
                running=True,
                restarted=True,
                _if=any_changed(applied),
                _sudo=True,
            )


def _port_range(port: int | tuple[int, int]) -> tuple[int, int]:
    """Validate the port boundary shared by ordinary and Mosh requests."""
    lower, upper = (port, port) if isinstance(port, int) else port
    if not 1 <= lower <= upper <= 65535:
        raise ValueError(_("The port range must be between 1 and 65535"))
    return lower, upper


def _select_policy(policy: Literal["baseline", "ruleset"]) -> str:
    """Return a command that atomically selects the boot policy symlink."""
    target = f"{NFTABLES_DIR}/active.nft"
    return f"ln -sfn {policy}.nft {target}.next && mv -f {target}.next {target}"
