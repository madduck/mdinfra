"""Schedule privileged file operations with explicit ownership and modes."""

from gettext import gettext as _
from io import StringIO

from pyinfra.api.operation import OperationMeta
from pyinfra.operations import files


def ensure_directory(
    path: str,
    *,
    user: str = "root",
    group: str = "root",
    mode: str = "0755",
    name: str | None = None,
) -> OperationMeta:
    """Create or update a directory with sudo.

    Args:
        path: Remote directory path.
        user: Account that owns the directory.
        group: Group that owns the directory.
        mode: Directory permissions as an octal string.
        name: Operation label. The default label includes the path.

    Returns:
        Pyinfra metadata for the directory operation.
    """
    return files.directory(
        name=name or _("Ensure {path} exists").format(path=path),
        path=path,
        user=user,
        group=group,
        mode=mode,
        _sudo=True,
    )


def write_executable(
    path: str, content: str, *, name: str | None = None, create_remote_dir: bool = False
) -> OperationMeta:
    """Install trusted text as a root-owned executable with mode 0755.

    Args:
        path: Remote file path.
        content: Complete executable text, including any interpreter line.
        name: Operation label.
        create_remote_dir: Let Pyinfra create the parent directory if needed.

    Returns:
        Pyinfra metadata for the file operation.
    """
    return files.put(
        name=name or _(f"Install {path}"),
        src=StringIO(content),
        dest=path,
        user="root",
        group="root",
        mode="0755",
        create_remote_dir=create_remote_dir,
        _sudo=True,
    )
