import importlib.resources
from pathlib import Path
from typing import Never

import jinja2


def get_template_path(name: str) -> str | Never:
    with importlib.resources.path("mdinfra", "templates") as templates_path:
        loader = jinja2.FileSystemLoader(
            [
                Path.cwd() / "templates",
                templates_path,
            ]
        )
        _, fname, _ = loader.get_source(
            jinja2.Environment(loader=loader, autoescape=True), name
        )
        return str(fname)
