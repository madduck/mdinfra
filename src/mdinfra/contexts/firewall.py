"""Collect host-local network requirements for a single firewall application."""

from __future__ import annotations

from collections.abc import Callable, Mapping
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
from ..operations.nftables import install_support, no_failed_operations, remove_stale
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
    policy from disk. Pyinfra logs finalisation under ``nftables``. Hosts share
    one complete-policy write operation with per-host file lists and diffs.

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
        self._after_apply: dict[str, Callable[[Callable[[], bool]], None]] = {}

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

    def after_apply(
        self, name: str, callback: Callable[[Callable[[], bool]], None]
    ) -> None:
        """Register operations to run after successful complete-policy application.

        The callback schedules Pyinfra operations under ``nftables`` during
        finalisation. Pass its condition as ``_if`` to each operation. Pyinfra
        evaluates the condition when it runs the operation. The condition is
        true only if the complete policy loaded successfully.

        Args:
            name: Stable owner-qualified callback identifier.
            callback: Function that receives the policy-load condition and
                schedules the follow-up operations.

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

        baseline, helper, unit_file = bootstrap_files(config)
        install_support()
        write_template(baseline, sudo=True, trim=True)
        write_template(helper, sudo=True, trim=True)
        if self._service_drop_ins:
            ensure_directory(_SERVICE_DROP_IN_DIR)

        def get_unit_files() -> tuple[ManagedFile, ...]:
            # Keep the operation hash shared across hosts with different drop-ins.
            return (unit_file, *self._service_drop_ins.values())

        units = write_files(
            name=_("Write the firewall unit and drop-ins"),
            managed_files=get_unit_files,
            trim=True,
            _sudo=True,
        )
        reload_if_changed(units, name="Load the firewall unit")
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

        for callback in self._after_apply.values():
            callback(policy_loaded)
