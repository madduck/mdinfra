"""Collect host-local sudoers rules and apply them as one policy."""

from __future__ import annotations

from collections.abc import Callable, Generator, Mapping
from gettext import gettext as _
from shlex import quote
from typing import Any

from jinja2 import Environment, StrictUndefined
from pyinfra.api.command import StringCommand
from pyinfra.api.operation import operation
from pyinfra.context import host
from pyinfra.facts.server import Command, Hostname
from pyinfra.operations import apt, server

from ..constants import PROJECT_NAME
from ..operations.files import with_managed_header
from ..sudoers import (
    Fragment,
    SudoConfig,
    builtin_fragments,
    quote_value,
    validate_fragment_name,
)
from ..util import get_template_loader
from ._base import DeployContext

_DEFAULT_CONFIG = SudoConfig()


@operation()
def _apply_policy(get_script: Callable[[], str]) -> Generator[StringCommand]:
    """Validate the policy and yield a command only if publication is needed."""
    script = get_script()
    mode = "check" if host.state.is_executing else "plan"
    # A failed check needs the normal operation to show the original error.
    probe = (
        f"if sh -c {quote(script)} sh {mode} >/dev/null 2>&1; "
        "then printf '%s\\n' sudoers-current; fi"
    )
    if host.get_fact(Command, command=probe) != "sudoers-current":
        yield StringCommand(script)


class Sudoers(DeployContext[Fragment]):
    """Collect fragments for one host and schedule the full policy on exit."""

    _name = "sudoers"

    def __init__(
        self,
        *,
        config: SudoConfig = _DEFAULT_CONFIG,
        no_password_group: str | None = None,
        username: str = PROJECT_NAME,
    ) -> None:
        """Initialise a policy plan from explicit sudoers configuration.

        Args:
            config: Values for the managed sudoers defaults.
            no_password_group: System group to create and grant passwordless sudo.
                If None, omit the group fragment.
            username: Existing account to grant passwordless sudo without a terminal.
        """
        super().__init__()
        self._config = config
        self._no_password_group = no_password_group
        self._username = username

    def register_fragment(
        self,
        name: str,
        *,
        template: str,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        """Register a template for a file under ``/etc/sudoers.d``.

        Args:
            name: File name, including a prefix to control the load order.
                Use only ASCII letters, digits, hyphens, and underscores.
            template: Path relative to the template loader's root.
            context: Variables to pass to the template.

        Raises:
            RuntimeError: If the context is not open on the current host.
            ValueError: If the name is invalid, reserved, or used differently.
        """
        self._require_open()
        validate_fragment_name(name)
        self._register(name, (template, dict(context or {})))

    def _finalise(self) -> None:
        hostname: str | None = self._host.get_fact(Hostname, _sudo=False)
        builtins = builtin_fragments(
            self._config,
            hostname=hostname,
            username=self._username,
            no_password_group=self._no_password_group,
        )
        for name, fragment in builtins.items():
            self._register(name, fragment)

        # Render shell and sudoers syntax, not HTML.
        environment = Environment(
            loader=get_template_loader(),
            undefined=StrictUndefined,
            autoescape=False,  # nosec B701
            keep_trailing_newline=True,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        environment.filters.update(shquote=quote, sudoers_quote=quote_value)
        fragments = {
            name: with_managed_header(
                environment.get_template(template).render(context)
            )
            for name, (template, context) in sorted(self._fragments.items())
        }
        script = environment.get_template("sudo/apply.sh.j2").render(
            fragments=fragments, managed_header=with_managed_header("")
        )
        # A direct root connection can install sudo on a bare host.
        use_sudo = self._host.get_fact(Command, command="id -u", _sudo=False) != "0"
        apt.packages(name=_("Install sudo"), packages="sudo", _sudo=use_sudo)
        if self._no_password_group is not None:
            server.group(
                name=_("Create the passwordless sudo group"),
                group=self._no_password_group,
                system=True,
                _sudo=use_sudo,
            )

        def get_script() -> str:
            # Pyinfra hashes the function name, not the host's rendered policy.
            return script

        # Keep all policy writes in one sudo invocation. Do not ask the policy
        # for permission partway through the update.
        _apply_policy(
            get_script=get_script,
            name=_("Validate and install sudoers"),
            _sudo=use_sudo,
        )
