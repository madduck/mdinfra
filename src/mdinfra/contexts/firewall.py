"""Collect host-local network requirements for a single firewall application."""

from __future__ import annotations

import re
from collections.abc import Mapping
from gettext import gettext as _
from typing import Any, Literal

from pyinfra.operations import server, systemd

from ..facts.nftables import PolicyCurrent
from ..nftables import (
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
from ..operations.files import ensure_directory, write_files, write_template
from ..operations.nftables import (
    install_support,
    no_failed_operations,
    remove_stale,
    run_reload_callbacks,
)
from ..operations.systemd import reload_if_changed
from ..util import ManagedFile
from ._base import DeployContext

_SERVICE_DROP_IN_DIR = f"/etc/systemd/system/{SERVICE_NAME}.d"


class Firewall(DeployContext[ManagedFile]):
    """Collect requirements and apply the verified complete policy on exit.

    Create one instance inside the deployment for each host. Configuration is
    passed explicitly, not read from inventory data. The context owns every
    ``*.nft`` file in ``include.d``. Local rules belong in ``local.d`` and load
    only with the complete policy. The live policy stays in place until the
    complete policy applies successfully. The context owns the nftables
    systemd drop-in directory and installs registered drop-ins. Pyinfra reports
    no changes if the verified policy matches the snapshot already active on
    this boot. The service starts from the last accepted complete policy, or
    the baseline if none exists. A service reload validates and applies the
    policy from disk. Registered recovery executables run in separate units
    after successful loads. Pyinfra logs finalisation under ``nftables``. Hosts
    share one complete-policy write operation with per-host file lists and diffs.
    Hosts with registered callbacks share one callback operation.

    Args:
        nftables: Firewall settings. The safety hatch defaults to TCP port 22.
    """

    _name = "firewall"
    _deploy_name = "nftables"

    def __init__(self, nftables: dict[str, Any] | None = None) -> None:
        """Initialise an empty plan from explicit firewall settings."""
        super().__init__()
        self._config = NftablesConfig.from_host_data(nftables or {})
        self._service_drop_ins: dict[str, ManagedFile] = {}
        self._reload_callbacks: dict[str, str] = {}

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
        self._register(filename[3:], managed)

    def register_service_drop_in(
        self, filename: str, *, template: str, context: Mapping[str, Any]
    ) -> None:
        """Register a drop-in for ``nftables.service``.

        The firewall context creates the directory and installs the file before
        it reloads systemd or applies the firewall policy.

        Args:
            filename: A filename ending in ``.conf``, without directory components.
            template: Template path relative to the template loader's root.
            context: Template variables for this drop-in.

        Raises:
            RuntimeError: If the context is not open on this host.
            ValueError: If the filename is invalid or the registration conflicts.
        """
        self._require_open()
        if "/" in filename or not filename.endswith(".conf"):
            raise ValueError(_("Use a .conf filename without directory components"))
        managed = ManagedFile(
            f"{_SERVICE_DROP_IN_DIR}/{filename}",
            template,
            context,
            "0644",
            "root",
            "root",
        )
        if self._service_drop_ins.setdefault(filename, managed) != managed:
            raise ValueError(
                _("The firewall drop-in has conflicting uses: {name!r}").format(
                    name=filename
                )
            )

    def on_reload(self, service: str, *, callback: str) -> None:
        """Register a service executable to run after a successful firewall load.

        The firewall generates one systemd unit per service. The unit runs
        outside the firewall job, after both the firewall and daemon jobs.
        It passes ``full`` if the configuration flushes the entire ruleset,
        or ``managed`` if it only replaces the firewall table. The callback
        must tolerate missing sets when the firewall loads the baseline.

        Args:
            service: Name of the daemon's systemd ``.service`` unit.
            callback: Absolute path to a root-owned executable on the host.

        Raises:
            RuntimeError: If the context is not open on this host.
            ValueError: If the service or path is invalid or the service already
                has a different callback.
        """
        self._require_open()
        if service == SERVICE_NAME or not re.fullmatch(
            r"[A-Za-z0-9_][A-Za-z0-9_.-]*(?:@[A-Za-z0-9_.-]+)?\.service", service
        ):
            raise ValueError(_("Invalid firewall callback service") + f": {service!r}")
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", callback):
            raise ValueError(_("Invalid firewall callback path") + f": {callback!r}")
        previous = self._reload_callbacks.setdefault(service, callback)
        if previous != callback:
            raise ValueError(
                _("The firewall callback has conflicting uses") + f": {service!r}"
            )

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

        def get_managed_files() -> tuple[ManagedFile, ...]:
            # Pyinfra hashes the function name, not the host's captured file list.
            return complete

        services = tuple(sorted(self._reload_callbacks))
        reload_units = tuple(
            f"mdinfra-nftables-reload-{service}" for service in services
        )
        baseline, helper, unit_file = bootstrap_files(
            config, services=services, reload_units=reload_units
        )
        scope = "full" if self.enforce_entire_ruleset else "managed"

        def get_unit_files() -> tuple[ManagedFile, ...]:
            # Keep the operation hash shared across hosts with different units.
            return (
                unit_file,
                *self._service_drop_ins.values(),
                *(
                    ManagedFile(
                        f"/etc/systemd/system/{unit}",
                        "nftables/reload-callback.service.j2",
                        {
                            "service": service,
                            "firewall_service": SERVICE_NAME,
                            "callback": self._reload_callbacks[service],
                            "scope": scope,
                        },
                        mode="0644",
                        user="root",
                        group="root",
                    )
                    for service, unit in zip(services, reload_units, strict=True)
                ),
            )

        install_support()
        write_template(baseline, sudo=True, trim=True)
        write_template(helper, sudo=True, trim=True)
        if self._service_drop_ins:
            ensure_directory(_SERVICE_DROP_IN_DIR)
        units = write_files(
            name=_("Write the firewall units and drop-ins"),
            managed_files=get_unit_files,
            trim=True,
            _sudo=True,
        )
        reload_if_changed(units, name=_("Load the firewall units"))
        write_files(
            name=_("Write the complete firewall configuration"),
            managed_files=get_managed_files,
            trim=True,
            _sudo=True,
        )
        remove_stale(set(planned))

        successful = no_failed_operations(self._host)
        applied = server.shell(
            name="Validate, apply, and select the complete firewall",
            commands=f"{POLICY_TOOL} publish",
            # Compare the draft after the writes and removals, not during prepare.
            _if=[
                successful,
                lambda: not self._host.get_fact(PolicyCurrent, _sudo=True),
            ],
            _sudo=True,
        )
        systemd.service(
            name="Ensure the firewall service is running",
            service=SERVICE_NAME,
            running=True,
            enabled=config.boot_enabled,
            _if=successful,
            _sudo=True,
        )

        def policy_loaded() -> bool:
            # The helper can still skip the load if another process published first.
            return applied.did_change() and "policy-applied" in applied.stdout_lines

        def get_reload_units() -> tuple[str, ...]:
            return reload_units

        if reload_units:
            run_reload_callbacks(
                name=_("Run firewall reload callbacks"),
                get_units=get_reload_units,
                _if=policy_loaded,
                _sudo=True,
            )
