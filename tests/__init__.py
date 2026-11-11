"""Shared Jinja environment for tests of packaged templates."""

from jinja2 import Environment, PackageLoader, StrictUndefined

template_env = Environment(
    loader=PackageLoader("mdinfra"),
    keep_trailing_newline=True,
    undefined=StrictUndefined,
    autoescape=False,  # nosec B701 -- plain config text, never HTML
    trim_blocks=True,
    lstrip_blocks=True,
)
