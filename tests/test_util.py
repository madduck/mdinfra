"""Tests for the shared Jinja loader."""

from pathlib import Path

import jinja2
import pytest

from mdinfra.util import get_template_loader, get_template_path


def test_loader_finds_packaged_template(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The loader falls back to a template shipped in the package."""
    monkeypatch.chdir(tmp_path)
    loader = get_template_loader()
    environment = jinja2.Environment(loader=loader, autoescape=True)

    source, filename, _ = loader.get_source(environment, "empty.j2")

    assert source == ""
    assert filename is not None
    assert Path(filename).name == "empty.j2"


def test_loader_prefers_local_template(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A template in ./templates takes precedence over the packaged one."""
    templates = tmp_path / "templates"
    templates.mkdir()
    local = templates / "empty.j2"
    local.write_text("local override", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    loader = get_template_loader()
    environment = jinja2.Environment(loader=loader, autoescape=True)

    source, filename, _ = loader.get_source(environment, "empty.j2")

    assert source == "local override"
    assert filename == str(local)


def test_loader_raises_for_missing_template(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Jinja reports a template that is missing from both locations."""
    monkeypatch.chdir(tmp_path)
    loader = get_template_loader()
    environment = jinja2.Environment(loader=loader, autoescape=True)

    with pytest.raises(jinja2.TemplateNotFound):
        loader.get_source(environment, "does-not-exist.j2")


def test_get_template_path_finds_packaged_template(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The path helper finds a template shipped in the package."""
    monkeypatch.chdir(tmp_path)

    result = Path(get_template_path("empty.j2"))

    assert result.name == "empty.j2"
    assert result.is_file()


def test_get_template_path_prefers_local_template(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A local override supplies the path passed to pyinfra."""
    templates = tmp_path / "templates"
    templates.mkdir()
    local = templates / "empty.j2"
    local.write_text("local override", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert get_template_path("empty.j2") == str(local)


def test_get_template_path_reuses_loader_without_reading_source(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Resolve a filename without reading the source before Pyinfra does."""
    monkeypatch.chdir(tmp_path)
    loader = get_template_loader()

    def unexpected_source(*args: object) -> str:
        raise AssertionError("Path resolution read template source")

    monkeypatch.setattr(loader, "get_source", unexpected_source)
    assert Path(get_template_path("empty.j2", loader=loader)).is_file()


def test_get_template_path_raises_for_missing_template(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The path helper preserves Jinja’s missing-template error."""
    monkeypatch.chdir(tmp_path)

    with pytest.raises(jinja2.TemplateNotFound):
        get_template_path("does-not-exist.j2")
