"""Collect, persist, and apply kernel settings for one host."""

import re
from collections.abc import Generator, Mapping
from gettext import gettext as _
from io import StringIO
from shlex import quote

from pyinfra.api.command import StringCommand
from pyinfra.api.operation import operation
from pyinfra.context import host
from pyinfra.facts.server import Command, LinuxDistribution
from pyinfra.operations import files, server

from ..operations.files import ensure_directory, with_managed_header
from ._base import DeployContext

_DIRECTORY = "/etc/sysctl.d"
_MAIN_FILE = "90-mdinfra.conf"
_LOCAL_DIR = "/usr/local/lib/sysctl.d"


def _normalise(settings: Mapping[str, int | str]) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for key, value in settings.items():
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*", key):
            raise ValueError(_("Use a concrete sysctl key: {key!r}").format(key=key))
        if type(value) not in (int, str):
            raise ValueError(
                _("Use an integer or string for sysctl key {key!r}").format(key=key)
            )
        text = str(value)
        if any(character in text for character in "\r\n\0"):
            raise ValueError(
                _("Use a single-line value for sysctl key {key!r}").format(key=key)
            )
        pairs[key] = text.strip()
    return pairs


@operation()
def _remove_unmanaged(filenames: tuple[str, ...]) -> Generator[StringCommand]:
    """Remove unlisted top-level files and links without following symlinks."""
    names = " -o ".join(f"-name {quote(name)}" for name in filenames)
    # Keep regular files at the planned names, and never write through an old
    # symlink at one of those names. Let files.link manage the reserved local path.
    find = (
        rf"find {_DIRECTORY} -mindepth 1 -maxdepth 1 ! -name local "
        rf"\( -type f ! \( {names} \) -o -type l \)"
    )
    probe = f"if test -d {_DIRECTORY}; then {find} -print -quit; fi"
    if host.get_fact(Command, command=probe):
        yield StringCommand(find, "-delete")


class Sysctl(DeployContext[dict[str, str]]):
    """Collect kernel settings and reapply them on successful exit.

    This context owns the files and links in ``/etc/sysctl.d``. It keeps local
    configuration in ``/usr/local/lib/sysctl.d`` outside its control.
    """

    _name = "sysctl"

    def __init__(self, settings: Mapping[str, int | str] | None = None) -> None:
        """Start a host plan with the settings for ``90-mdinfra.conf``.

        Args:
            settings: Concrete sysctl keys and their required values.
        """
        super().__init__()
        self._settings = _normalise(settings or {})

    def require(
        self, settings: Mapping[str, int | str], *, source: str, prio: int = 50
    ) -> None:
        """Register a file of required sysctl settings for the current host.

        Args:
            settings: Concrete sysctl keys and their required values.
            source: File identifier with ASCII letters, digits, hyphens or
                underscores. Start with a letter or digit.
            prio: File order from 0 to 99. Lower numbers load first.

        Raises:
            RuntimeError: If the context is not open on this host.
            ValueError: If the file name or settings are invalid or the file
                already has different settings.
        """
        self._require_open()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", source):
            raise ValueError(
                _("Invalid sysctl source: {source!r}").format(source=source)
            )
        if type(prio) is not int or not 0 <= prio <= 99:
            raise ValueError(_("Use a sysctl priority from 0 to 99"))
        filename = f"{prio:02d}-{source}.conf"
        if filename == _MAIN_FILE:
            raise ValueError(
                _("The sysctl file {filename} is reserved").format(filename=filename)
            )
        self._register(filename, _normalise(settings))

    def _finalise(self) -> None:
        configs = dict(sorted({**self._fragments, _MAIN_FILE: self._settings}.items()))
        required: dict[str, tuple[str, str]] = {}
        for filename, settings in configs.items():
            for key, value in sorted(settings.items()):
                previous, origin = required.setdefault(key, (value, filename))
                if previous != value:
                    raise ValueError(
                        _(
                            "Conflicting sysctl values for {key}: {first}, {second}"
                        ).format(key=key, first=origin, second=filename)
                    )

        ensure_directory(_DIRECTORY)
        # The same keys can have a different file order on different hosts.
        updates = self._host.loop(required.items())  # type: ignore[no-untyped-call]
        for key, (value, _origin) in updates:
            server.sysctl(
                name=_("Set sysctl {key}").format(key=key),
                key=key,
                value=value,
                persist=False,
                _sudo=True,
            )

        _remove_unmanaged(
            name=_("Remove unmanaged sysctl files"),
            filenames=tuple(configs),
            _sudo=True,
        )
        for filename, settings in configs.items():
            path = f"{_DIRECTORY}/{filename}"
            content = "".join(
                f"{key} = {value}\n" for key, value in sorted(settings.items())
            )
            files.put(
                name=_("Write {path}").format(path=path),
                src=StringIO(with_managed_header(content)),
                dest=path,
                user="root",
                group="root",
                mode="0644",
                create_remote_dir=False,
                _sudo=True,
            )
        files.link(
            name=_("Link the local sysctl directory"),
            path=f"{_DIRECTORY}/local",
            target=_LOCAL_DIR,
            user="root",
            group="root",
            create_remote_dir=False,
            _sudo=True,
        )
        distro = self._host.get_fact(LinuxDistribution, _sudo=False)
        major = distro["major"]
        unit = "systemd-sysctl.service"
        if distro["name"] == "Debian" and major is not None and major < 14:
            unit = "procps.service"
        server.shell(
            name=_("Reload {unit}").format(unit=unit),
            commands=f"systemctl reload-or-restart {unit}",
            _sudo=True,
        )
