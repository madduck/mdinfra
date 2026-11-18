"""Collect host-local network requirements for a single firewall application."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from gettext import gettext as _
from types import TracebackType
from typing import Any, Literal

from pyinfra.api.host import Host
from pyinfra.context import ctx_host
from pyinfra.operations import server, systemd
from pyinfra.operations.util import any_changed

from .nftables import (
    INCLUDE_DIR,
    POLICY_TOOL,
    SERVICE_NAME,
    DportRule,
    NftablesConfig,
    bootstrap_files,
    build_openport_rules,
    complete_policy_files,
    fragment_filename,
    policy_file,
    port_range,
)
from .operations.nftables import install_support, no_failed_operations, remove_stale
from .operations.templates import write_files, write_template
from .util import ManagedFile


class Firewall:
    """Collect requirements and apply the verified complete policy on exit.

    Create one instance inside the deployment for each host. Configuration is
    passed explicitly, not read from inventory data. The context owns every
    ``*.nft`` file in ``include.d``. Local rules belong in ``local.d`` and load
    only with the complete policy. The live policy stays in place until the
    complete policy applies successfully. The deploy skips the load if the
    verified policy matches the snapshot already active on this boot. The
    service loads the last accepted complete policy, or the baseline if none
    exists. Pyinfra logs finalisation under ``firewall``. Complete-policy files
    share one write operation, with per-file comparisons and diffs.

    Args:
        nftables: Firewall settings. The safety hatch defaults to TCP port 22.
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
        """Start collecting firewall requirements for the current host."""
        if self._entered:
            raise RuntimeError(_("This firewall context was already entered"))
        current: Host = ctx_host.get()  # type: ignore[no-untyped-call]
        if getattr(current.data, "_mdinfra_firewall_active", False):
            raise RuntimeError(_("A firewall context is already active for this host"))
        self._host = current
        self._entered = True
        current.data._mdinfra_firewall_active = True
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
                # Name the argument scope without inheriting deploy-wide arguments.
                with self._host.deploy(
                    name="firewall",
                    kwargs={  # type: ignore[arg-type]
                        "_ignore_errors": False,
                        "_continue_on_error": False,
                        "_if": [],
                    },
                    data={},
                    in_deploy=False,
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
        lower, upper = port_range(port)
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
        managed = policy_file(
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
        fails or the policy does not need to load. Do not override that condition
        in the callback.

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

    def _finalise(self) -> None:
        config = self._config
        planned = {
            managed.path: managed
            for managed in complete_policy_files(config, build_openport_rules(config))
        }
        for fragment in self._fragments.values():
            if fragment.path in planned:
                raise ValueError(
                    _("The firewall request has conflicting uses")
                    + f": {fragment.path!r}"
                )
            planned[fragment.path] = fragment
        complete = tuple(planned[path] for path in sorted(planned))
        baseline, helper, unit_file = bootstrap_files(config)
        install_support()
        write_template(baseline, sudo=True, trim=True)
        write_template(helper, sudo=True, trim=True)
        unit = write_template(unit_file, sudo=True, trim=True)
        systemd.daemon_reload(
            name="Load the firewall unit", _if=any_changed(unit), _sudo=True
        )
        write_files(
            name=_("Write the complete firewall configuration"),
            managed_files=complete,
            trim=True,
            _sudo=True,
        )
        remove_stale(set(planned))

        applied = server.shell(
            name="Validate, apply, and select the complete firewall",
            commands=f"{POLICY_TOOL} publish",
            _if=no_failed_operations(self._host),
            _sudo=True,
        )
        systemd.service(
            name="Ensure the firewall service is running",
            service=SERVICE_NAME,
            running=True,
            enabled=config.boot_enabled,
            _if=any_changed(applied),
            _sudo=True,
        )

        def policy_loaded() -> bool:
            # Pyinfra reports a change whenever this shell command succeeds.
            return applied.did_change() and "policy-applied" in applied.stdout_lines

        with self._host.deploy(
            name="after apply",
            kwargs={"_if": [policy_loaded]},  # type: ignore[arg-type]
            data={},
            in_deploy=False,
        ):
            for callback in self._after_apply.values():
                callback()
