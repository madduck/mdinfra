"""Deployments for Puppet on hosts that use systemd."""

from collections.abc import Generator
from gettext import gettext as _

from pyinfra.api.command import QuoteString, StringCommand
from pyinfra.api.deploy import deploy
from pyinfra.api.operation import operation
from pyinfra.context import host
from pyinfra.facts.server import Command
from pyinfra.operations import apt, systemd

from ..operations.systemd import mask


@deploy(name="puppet")
def disable(purge: bool = False) -> None:
    """Stop Puppet and prevent systemd from starting it again.

    Args:
        purge: If True, purge the installed ``puppet-agent`` package with APT
            after masking the service.
    """
    systemd.service(
        name=_("Stop Puppet"),
        service="puppet.service",
        running=False,
        _sudo=True,
    )
    mask(name=_("Mask puppet.service"), unit="puppet.service", _sudo=True)
    if purge:
        apt.packages(
            name=_("Purge Puppet"),
            packages="puppet-agent",
            present=False,
            purge=True,
            _sudo=True,
        )


@operation()
def _remove_paths(paths: list[str]) -> Generator[StringCommand]:
    """Remove the batch only if at least one path still exists."""
    if not paths:
        return

    quoted_paths = tuple(map(QuoteString, paths))
    probe = StringCommand(
        "for path in",
        *quoted_paths,
        '; do if [ -e "$path" ] || [ -L "$path" ]; then echo exists; break; fi; done',
    )
    if host.get_fact(Command, command=probe.get_raw_value()):
        yield StringCommand("rm -rf --", *quoted_paths)


@deploy(name="puppet")
def cleanup(paths: list[str]) -> None:
    """Remove the listed files and directories with sudo in one operation.

    Args:
        paths: Exact paths on each target host. The operation removes
            directories with their contents and ignores missing paths.
    """
    _remove_paths(
        paths=paths, name=_("Remove Puppet files and directories"), _sudo=True
    )
