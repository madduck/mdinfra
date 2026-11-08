from pathlib import Path

import jinja2
import pytest

from mdinfra.util import get_template_loader, get_template_path, render_template


def test_get_template_path_finds_packaged_template(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Falls back to the template shipped inside the package."""
    monkeypatch.chdir(tmp_path)  # no ./templates here

    result = Path(get_template_path("empty.j2"))

    assert result.name == "empty.j2"
    assert result.is_file()
    assert "templates" in result.parts


def test_get_template_path_prefers_cwd_template(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A template in ./templates shadows the packaged one."""
    templates = tmp_path / "templates"
    templates.mkdir()
    local = templates / "empty.j2"
    local.write_text("local override", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert Path(get_template_path("empty.j2")) == local


def test_get_template_path_raises_for_missing_template(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A name that exists in neither location raises."""
    monkeypatch.chdir(tmp_path)

    with pytest.raises(jinja2.TemplateNotFound):
        get_template_path("does-not-exist.j2")


def test_get_template_loader_is_a_filesystem_loader() -> None:
    """The loader searches the filesystem for templates."""
    assert isinstance(get_template_loader(), jinja2.FileSystemLoader)


def test_render_template_passes_context(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Keyword arguments become template variables, without escaping."""
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "context.j2").write_text("value: {{ value }}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert render_template("context.j2", value="<not escaped>") == (
        "value: <not escaped>"
    )


def test_render_template_raises_for_missing_template() -> None:
    """A name that exists in neither location raises."""
    with pytest.raises(jinja2.TemplateNotFound):
        render_template("does-not-exist.j2")
