"""Operations to manage systemd units."""

from __future__ import annotations

from collections.abc import Generator

from pyinfra.api.command import QuoteString, StringCommand
from pyinfra.api.operation import OperationMeta, operation
from pyinfra.context import host
from pyinfra.facts.systemd import _make_systemctl_cmd
from pyinfra.operations import systemd
from pyinfra.operations.util import any_changed

from ..facts.systemd import Enabled


def reload_if_changed(*unit_writes: OperationMeta, name: str) -> OperationMeta:
    """Reload the system manager with sudo if any unit write changes a file.

    Args:
        *unit_writes: Metadata returned by the operations that install the units.
        name: Operation label for the reload.

    Returns:
        Pyinfra metadata for the conditional reload.
    """
    return systemd.daemon_reload(name=name, _if=any_changed(*unit_writes), _sudo=True)


def _mask_cmd(
    verb: str,
    unit: str,
    user_mode: bool,
    machine: str | None,
    user_name: str | None,
) -> StringCommand:
    """Return a ``systemctl mask``/``unmask`` command for a unit.

    Args:
        verb: Either ``mask`` or ``unmask``.
        unit: The name of the systemd unit to act on.
        user_mode: Act on the per-user systemd manager instead of the system
            manager.
        machine: The machine name to connect to.
        user_name: Connect to a specific user's systemd session.

    Returns:
        The shell command that masks or unmasks the unit.
    """
    systemctl_cmd = _make_systemctl_cmd(  # type: ignore[no-untyped-call]
        user_mode=user_mode,
        machine=machine,
        user_name=user_name,
    )
    return StringCommand(systemctl_cmd, verb, QuoteString(unit))


@operation(is_idempotent=True)
def mask(
    unit: str,
    user_mode: bool = False,
    machine: str | None = None,
    user_name: str | None = None,
) -> Generator[StringCommand, None, None]:
    """Mask a systemd unit so that it cannot be started.

    A masked unit is linked to ``/dev/null``, which prevents systemd from
    starting it manually or as a dependency. The operation is skipped if the
    unit is already masked.

    Args:
        unit: The name of the systemd unit to mask.
        user_mode: Act on the per-user systemd manager instead of the system
            manager.
        machine: The machine name to connect to.
        user_name: Connect to a specific user's systemd session.

    **Example:**

    .. code:: python

        from mdinfra.operations import systemd

        systemd.mask(
            name="Mask the apt-daily timer",
            unit="apt-daily.timer",
        )
    """
    is_masked = (
        host.get_fact(
            Enabled,
            unit=unit,
            user_mode=user_mode,
            machine=machine,
            user_name=user_name,
        )
        == "masked"
    )

    if not is_masked:
        yield _mask_cmd("mask", unit, user_mode, machine, user_name)


@operation(is_idempotent=True)
def unmask(
    unit: str,
    user_mode: bool = False,
    machine: str | None = None,
    user_name: str | None = None,
) -> Generator[StringCommand, None, None]:
    """Unmask a systemd unit so that it can be started again.

    This undoes :func:`mask`. The operation is skipped if the unit is not
    masked.

    Args:
        unit: The name of the systemd unit to unmask.
        user_mode: Act on the per-user systemd manager instead of the system
            manager.
        machine: The machine name to connect to.
        user_name: Connect to a specific user's systemd session.

    **Example:**

    .. code:: python

        from mdinfra.operations import systemd

        systemd.unmask(
            name="Unmask the ssh service",
            unit="ssh.service",
        )
    """
    is_masked = (
        host.get_fact(
            Enabled,
            unit=unit,
            user_mode=user_mode,
            machine=machine,
            user_name=user_name,
        )
        == "masked"
    )

    if is_masked:
        yield _mask_cmd("unmask", unit, user_mode, machine, user_name)
