import importlib.resources
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jinja2
from jinja2.loaders import split_template_path


@dataclass(frozen=True)
class ManagedFile:
    """Describe a template, remote file metadata and ownership comment.

    Set ``comment`` to None to write the rendered text without a comment.
    ``insert_after_line`` counts the lines to retain above the comment.
    """

    path: str
    template: str
    context: Mapping[str, Any]
    mode: str
    user: str | None
    group: str | None
    comment: str | None = "# {}"
    insert_after_line: int = 0


def get_template_loader() -> jinja2.FileSystemLoader:
    """Return a loader that searches ``./templates`` then the package.

    The loader is rooted so that ``extends``, ``import``, and ``include``
    resolve relative to the ``templates`` directory. A template in
    ``./templates`` shadows one of the same name shipped in the package.

    Returns:
        The configured loader.
    """
    with importlib.resources.path("mdinfra", "templates") as templates_path:
        return jinja2.FileSystemLoader(
            [
                Path.cwd() / "templates",
                templates_path,
            ]
        )


def get_template_path(
    name: str, *, loader: jinja2.FileSystemLoader | None = None
) -> str:
    """Return a template path using the shared loader’s search order.

    pyinfra opens ``src`` without consulting the Jinja loader. Resolve the
    path here so that local overrides and packaged templates both work.

    Args:
        name: The template name, relative to the ``templates`` directory.
        loader: The loader to reuse, or None to create one.

    Returns:
        The resolved filesystem path of the template.

    Raises:
        jinja2.TemplateNotFound: If the template is missing from both locations.
    """
    loader = loader if loader is not None else get_template_loader()
    parts = split_template_path(name)
    for directory in loader.searchpath:
        candidate = Path(directory).joinpath(*parts)
        if candidate.is_file():
            return str(candidate)
    raise jinja2.TemplateNotFound(name)
