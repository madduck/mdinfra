import importlib.resources
from pathlib import Path

import jinja2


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


def get_template_path(name: str) -> str:
    """Return a template path using the shared loader’s search order.

    pyinfra opens ``src`` without consulting the Jinja loader. Resolve the
    path here so that local overrides and packaged templates both work.

    Args:
        name: The template name, relative to the ``templates`` directory.

    Returns:
        The resolved filesystem path of the template.

    Raises:
        jinja2.TemplateNotFound: If the template is missing from both locations.
    """
    loader = get_template_loader()
    _, filename, _ = loader.get_source(
        jinja2.Environment(loader=loader, autoescape=True), name
    )
    return filename
