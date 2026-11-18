"""Describe sudoers rules without connecting to a host or running commands."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from gettext import gettext as _
from typing import Any, Literal

type Fragment = tuple[str, Mapping[str, Any]]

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


def builtin_fragments(
    config: SudoConfig,
    *,
    hostname: str | None,
    username: str,
    no_password_group: str | None,
) -> dict[str, Fragment]:
    """Build the file names, templates and variables for the built-in rules.

    Args:
        config: Values for the sudoers defaults.
        hostname: Target name as reported by the host.
        username: Account to grant passwordless sudo without a terminal.
        no_password_group: Group to grant passwordless sudo, if set.

    Returns:
        A mapping from file name to template path and variables.

    Raises:
        ValueError: If the host, user or group name cannot be used in sudoers.
    """
    if not _ACCOUNT.fullmatch(username):
        raise ValueError(_("Invalid sudoers user name") + f": {username!r}")
    if no_password_group is not None and not _ACCOUNT.fullmatch(no_password_group):
        raise ValueError(_("Invalid sudoers group name") + f": {no_password_group!r}")
    if not hostname or not _HOSTNAME.fullmatch(hostname):
        raise ValueError(
            _("Cannot use the target hostname in sudoers") + f": {hostname!r}"
        )

    hostnames = tuple(dict.fromkeys(("localhost", hostname, hostname.split(".")[0])))
    builtins: dict[str, Mapping[str, Any]] = {
        "00-defaults": {"config": config, "hostnames": hostnames},
        "00-root_may_sudo": {},
        "01-mdinfra": {"username": username},
        "README": {},
    }
    if no_password_group is not None:
        builtins["00-sudogroup"] = {"group": no_password_group}
    return {name: (f"sudo/{name}.j2", context) for name, context in builtins.items()}


def validate_fragment_name(name: str) -> None:
    """Reject file names that are reserved or unsafe for a sudoers fragment.

    Args:
        name: Proposed file name for a custom rule.

    Raises:
        ValueError: If the name is reserved or contains an invalid character.
    """
    if not _FRAGMENT.fullmatch(name) or name in _BUILTINS:
        raise ValueError(_("Invalid or reserved sudoers fragment name") + f": {name!r}")


def quote_value(value: str) -> str:
    """Quote a single-line string for a sudoers template.

    Args:
        value: Text to write as one value.

    Returns:
        The escaped value enclosed in double quotes.

    Raises:
        ValueError: If the text contains a line break or NUL character.
    """
    if any(char in value for char in "\n\r\0"):
        raise ValueError(_("A sudoers value must fit on one line"))
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'
