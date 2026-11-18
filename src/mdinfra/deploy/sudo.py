"""Install sudo and manage its sudoers policy."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from gettext import gettext as _
from shlex import quote
from typing import Any, Literal

from jinja2 import Environment, StrictUndefined
from pyinfra.api.deploy import deploy
from pyinfra.facts.server import Command, Hostname
from pyinfra.operations import apt, server

from .._deploy_context import DeployContext
from ..constants import PROJECT_NAME
from ..util import get_template_loader

_BUILTINS = frozenset(
    {"00-defaults", "00-root_may_sudo", "00-sudogroup", "01-mdinfra", "README"}
)
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]*\$?")
_FRAGMENT = re.compile(r"[A-Za-z0-9_-]+")
_HOSTNAME = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")


@dataclass(frozen=True)
class SudoConfig:
    """Defaults to write in the managed sudoers policy.

    Attribute names match the sudoers option names. Set a boolean to ``False``
    to negate that option in the policy.
    """

    env_reset: bool = True
    mail_badpass: bool = False
    secure_path: str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    lecture: bool = False
    ignore_dot: bool = True
    listpw: Literal["all", "always", "any", "never"] = "always"
    insults: bool = True
    requiretty: bool = True
    tty_tickets: bool = True
    passwd_tries: int = 1
    passprompt: str = "[sudo] %p@%H's password: "
    use_pty: bool = True


_DEFAULT_CONFIG = SudoConfig()


class Sudoers(DeployContext[tuple[str, Mapping[str, Any]]]):
    """Collect fragments for one host. Call :func:`ensure` inside the context."""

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
        if not _FRAGMENT.fullmatch(name) or name in _BUILTINS:
            raise ValueError(
                _("Invalid or reserved sudoers fragment name") + f": {name!r}"
            )
        self._register(name, (template, dict(context or {})))

    def _configure(
        self, config: SudoConfig, no_password_group: str | None, username: str
    ) -> None:
        self._require_open()
        if self._configured:
            raise RuntimeError(_("Call sudo.ensure only once per sudoers context"))
        if not _ACCOUNT.fullmatch(username):
            raise ValueError(_("Invalid sudoers user name") + f": {username!r}")
        if no_password_group is not None and not _ACCOUNT.fullmatch(no_password_group):
            raise ValueError(
                _("Invalid sudoers group name") + f": {no_password_group!r}"
            )
        hostname: str | None = self._host.get_fact(Hostname, _sudo=False)
        if not hostname or not _HOSTNAME.fullmatch(hostname):
            raise ValueError(
                _("Cannot use the target hostname in sudoers") + f": {hostname!r}"
            )
        hostnames = tuple(
            dict.fromkeys(("localhost", hostname, hostname.split(".")[0]))
        )
        builtins: dict[str, Mapping[str, Any]] = {
            "00-defaults": {"config": config, "hostnames": hostnames},
            "00-root_may_sudo": {},
            "01-mdinfra": {"username": username},
            "README": {},
        }
        if no_password_group is not None:
            builtins["00-sudogroup"] = {"group": no_password_group}
        for name, context in builtins.items():
            self._register(name, (f"sudo/{name}.j2", context))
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
        environment.filters.update(shquote=quote, sudoers_quote=_sudoers_quote)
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


def _sudoers_quote(value: str) -> str:
    if any(char in value for char in "\n\r\0"):
        raise ValueError(_("A sudoers value must fit on one line"))
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


@deploy(name="sudo")
def ensure(
    *,
    config: SudoConfig = _DEFAULT_CONFIG,
    no_password_group: str | None = None,
    username: str = PROJECT_NAME,
    sudoers: Sudoers | None = None,
) -> None:
    """Install sudo and replace the managed rules with the collected policy.

    Args:
        config: Values for the managed sudoers defaults.
        no_password_group: System group to create and grant passwordless sudo.
            If None, omit the group fragment.
        username: Existing account to grant passwordless sudo without a terminal.
        sudoers: Open context for this host, if other deploys register fragments.
            If None, install only the built-in policy.
    """
    if sudoers is None:
        with Sudoers() as sudoers:
            sudoers._configure(config, no_password_group, username)
    else:
        sudoers._configure(config, no_password_group, username)
