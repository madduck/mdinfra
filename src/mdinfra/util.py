import importlib.resources
from pathlib import Path
from typing import Never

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


def get_template_path(name: str) -> str | Never:
    """Return the filesystem path of a template, searched like the loader.

    Args:
        name: The template name, relative to the ``templates`` directory.

    Returns:
        The resolved path of the template.

    Raises:
        jinja2.TemplateNotFound: If no loader directory holds the template.
    """
    loader = get_template_loader()
    _, fname, _ = loader.get_source(
        jinja2.Environment(loader=loader, autoescape=True), name
    )
    return str(fname)


def render_template(name: str, **context: object) -> str:
    """Render a packaged template and return the result.

    The environment disables HTML autoescaping and trims block whitespace, so
    the output is plain configuration text.

    Args:
        name: The template name, relative to the ``templates`` directory.
        **context: The variables to pass to the template.

    Returns:
        The rendered text.
    """
    environment = jinja2.Environment(
        loader=get_template_loader(),
        keep_trailing_newline=True,
        undefined=jinja2.StrictUndefined,
        autoescape=False,  # nosec B701 -- plain config text, never HTML
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return environment.get_template(name).render(**context)
