"""Collect host-local sudoers rules and apply them as one policy."""

from __future__ import annotations

from collections.abc import Mapping
from gettext import gettext as _
from shlex import quote
from typing import Any

from jinja2 import Environment, StrictUndefined
from pyinfra.facts.server import Command, Hostname
from pyinfra.operations import apt, server

from ..sudoers import (
    Fragment,
    SudoConfig,
    builtin_fragments,
    quote_value,
    validate_fragment_name,
)
from ..util import get_template_loader
from ._base import DeployContext


class Sudoers(DeployContext[Fragment]):
    """Collect fragments for one host. Call ``sudo.ensure`` inside the context."""

    _name = "sudoers"

    def __init__(self) -> None:
        """Open a plan for extensions and the built-in policy on one host."""
        super().__init__()
        self._configured = False
        self._no_password_group: str | None = None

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

    def _configure(
        self, config: SudoConfig, no_password_group: str | None, username: str
    ) -> None:
        self._require_open()
        if self._configured:
            raise RuntimeError(_("Call sudo.ensure only once per sudoers context"))
        hostname: str | None = self._host.get_fact(Hostname, _sudo=False)
        builtins = builtin_fragments(
            config,
            hostname=hostname,
            username=username,
            no_password_group=no_password_group,
        )
        for name, fragment in builtins.items():
            self._register(name, fragment)
        self._no_password_group = no_password_group
        self._configured = True

    def _finalise(self) -> None:
        if not self._configured:
            raise RuntimeError(_("Call sudo.ensure inside the sudoers context"))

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
            name: environment.get_template(template).render(context)
            for name, (template, context) in sorted(self._fragments.items())
        }
        script = environment.get_template("sudo/apply.sh.j2").render(
            fragments=fragments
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
        # Run every policy change under a single sudo invocation so there is no
        # need to ask the policy for permission partway through the update.
        server.shell(
            name=_("Validate and install sudoers"), commands=script, _sudo=use_sudo
        )
