"""Collect host-local network requirements between two firewall applications."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from gettext import gettext as _
from types import TracebackType
from typing import Any, Literal

from pyinfra.api.host import Host
from pyinfra.context import ctx_host
from pyinfra.operations import apt, files, server, systemd
from pyinfra.operations.util import any_changed

from .deploys.nftables import _remove_stale, _write
from .nftables import (
    INCLUDE_DIR,
    NFTABLES_DIR,
    RUNTIME_DIR,
    SERVICE_FILE,
    DportRule,
    ManagedFile,
    NftablesConfig,
    build_openport_rules,
    fragment_filename,
    managed_files,
)
from .operations.nftables import write_files


class Firewall:
    """Apply a safe baseline, collect requirements, then apply them together.

    Create one instance inside the deployment for each host. Configuration is
    passed explicitly, not read from inventory data. The context owns every
    ``*.nft`` file in ``include.d``. Local rules belong in ``local.d`` and load
    only with the complete policy. Both policy boundaries always execute.
    The complete policy includes the baseline at load time.
    ``/run/nftables/active.nft`` selects the baseline until the complete policy
    applies successfully. A reboot resets the selector to the complete policy.
    Complete-policy files share one write operation, with per-file comparisons
    and diffs. Baseline writes and policy applications remain separate.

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
        self._fragments: dict[str, ManagedFile] = {}
        self._after_apply: dict[str, Callable[[], None]] = {}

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
                # Pyinfra merges nested _if lists when scheduling callbacks.
                with self._host.arguments(  # type: ignore[call-arg]
                    _ignore_errors=False, _continue_on_error=False, _if=[]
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
        self.register_fragment(
            name, template="nftables/rule.j2", context={"rule": rule}
        )

    @property
    def enforce_entire_ruleset(self) -> bool:
        """Return whether policy application flushes tables owned by other tools."""
        return self._config.enforce_entire_ruleset

    @property
    def template_context(self) -> dict[str, str]:
        """Return the shared table and incoming extension-chain names.

        Use these variables when rendering runtime helpers outside the firewall.
        Registered fragments receive them automatically.
        """
        return {"table_name": self._config.table_name, "input_chain_name": "input_new"}

    def register_fragment(
        self,
        name: str,
        *,
        template: str,
        context: Mapping[str, Any] | None = None,
        priority: int = 50,
    ) -> None:
        """Register a template for a managed nftables include.

        Fragments can declare sets, chains, and rules. The complete policy loads
        them by filename. They never load with the baseline.

        Args:
            name: Stable owner-qualified identifier, shared with port requests.
            template: Template path relative to the template loader's root.
            context: Template variables in addition to ``template_context``.
            priority: Filename prefix from 0 to 99. Lower values load first.

        Raises:
            RuntimeError: If the context is not open on this host.
            ValueError: If the name, priority, or registration conflicts.
        """
        self._require_open()
        if not 0 <= priority <= 99:
            raise ValueError(_("The fragment priority must be between 0 and 99"))
        filename = fragment_filename(name, priority)
        managed = ManagedFile(
            f"{INCLUDE_DIR}/{filename}",
            template,
            {**(context or {}), **self.template_context},
        )
        # The priority prefix is ordering metadata, not part of the identity.
        identifier = filename[3:]
        previous = self._fragments.get(identifier)
        if previous is not None and previous != managed:
            raise ValueError(
                _("The firewall request has conflicting uses") + f": {name!r}"
            )
        self._fragments[identifier] = managed

    def after_apply(self, name: str, callback: Callable[[], None]) -> None:
        """Register operations to run after successful complete-policy application.

        The callback schedules normal Pyinfra operations during finalisation.
        Those operations inherit a condition that skips them if application
        fails or is skipped. Do not override that condition in the callback.

        Args:
            name: Stable owner-qualified callback identifier.
            callback: Function that schedules the follow-up operations.

        Raises:
            RuntimeError: If the context is not open on this host.
            ValueError: If the identifier already names a different callback.
        """
        self._require_open()
        previous = self._after_apply.get(name)
        if previous is not None and previous is not callback:
            raise ValueError(
                _("The firewall callback has conflicting uses") + f": {name!r}"
            )
        self._after_apply[name] = callback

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
        files.directory(
            name=f"Ensure {RUNTIME_DIR} exists",
            path=RUNTIME_DIR,
            user="root",
            group="root",
            mode="0755",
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

    def _finalise(self) -> None:
        config = self._config
        planned = {
            managed.path: managed
            for managed in managed_files(config, build_openport_rules(config))
        }
        for fragment in self._fragments.values():
            if fragment.path in planned:
                raise ValueError(
                    _("The firewall request has conflicting uses")
                    + f": {fragment.path!r}"
                )
            planned[fragment.path] = fragment
        complete = tuple(
            managed
            for path, managed in sorted(planned.items())
            if path not in (SERVICE_FILE, f"{NFTABLES_DIR}/baseline.nft")
        )
        write_files(
            name=_("Write the complete firewall configuration"),
            managed_files=complete,
            _sudo=True,
        )
        _remove_stale({managed.path for managed in complete})
        deployment_host = self._host

        def successful() -> bool:
            result = deployment_host.state.results[deployment_host]
            return result.error_ops == 0 and result.ignored_error_ops == 0

        applied = server.shell(
            name="Validate, apply, and select the complete firewall",
            commands=[
                f"/usr/sbin/nft --check -f {NFTABLES_DIR}/ruleset.nft",
                f"/usr/sbin/nft -f {NFTABLES_DIR}/ruleset.nft",
                _select_policy("ruleset"),
            ],
            _if=successful,
            _sudo=True,
        )
        with self._host.arguments(_if=[any_changed(applied)]):  # type: ignore[call-arg]
            for callback in self._after_apply.values():
                callback()


def _port_range(port: int | tuple[int, int]) -> tuple[int, int]:
    """Validate an incoming port or inclusive range."""
    lower, upper = (port, port) if isinstance(port, int) else port
    if not 1 <= lower <= upper <= 65535:
        raise ValueError(_("The port range must be between 1 and 65535"))
    return lower, upper


def _select_policy(policy: Literal["baseline", "ruleset"]) -> str:
    """Return a command that atomically selects the runtime policy symlink."""
    target = f"{RUNTIME_DIR}/active.nft"
    return (
        f"ln -sfn {NFTABLES_DIR}/{policy}.nft {target}.next "
        f"&& mv -f {target}.next {target}"
    )
