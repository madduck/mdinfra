"""Template resolution and rendering through pyinfra deployments."""

from collections.abc import Callable
from io import IOBase
from pathlib import Path
from typing import Any

import pytest
from pyinfra.api.deploy import add_deploy
from pyinfra.api.host import Host
from pyinfra.api.operations import run_ops
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

from mdinfra.constants import CACHE_PATH
from mdinfra.contexts.firewall import Firewall
from mdinfra.deploys import libvirt, mosh, motd


@pytest.mark.parametrize(
    ("deployment", "deploy_kwargs", "template_name", "destination"),
    [
        (
            mosh.ensure,
            {},
            "mosh/rule.j2",
            "/etc/nftables/mdinfra/include.d/21-mosh.nft",
        ),
        (Firewall, {}, "nftables/ruleset.j2", "/etc/nftables/mdinfra/ruleset.nft"),
        (
            libvirt.ensure_daemon,
            {"libvirt": {}},
            "libvirt/libvirt-hook.sh.j2",
            "/etc/libvirt/hooks/libvirt-hook.sh",
        ),
        (motd.ensure, {}, "motd.j2", str(CACHE_PATH / "motd")),
    ],
)
def test_local_templates_use_pyinfra_context_and_loader(
    state: State,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    deployment: Callable[..., Any],
    deploy_kwargs: dict[str, Any],
    template_name: str,
    destination: str,
) -> None:
    """Local overrides inherit, include, and render with the pyinfra context."""
    templates = tmp_path / "templates"
    local = templates / template_name
    local.parent.mkdir(parents=True)
    local.write_text(
        "{% extends 'base.j2' %}{% block body %}"
        "{% include 'fragment.j2' %}{% include 'empty.j2' %}{% endblock %}",
        encoding="utf-8",
    )
    interpreter = "#!/bin/bash\n" if deployment is libvirt.ensure_daemon else ""
    (templates / "base.j2").write_text(
        interpreter + "BEGIN\n{% block body %}{% endblock %}END\n", encoding="utf-8"
    )
    (templates / "fragment.j2").write_text(
        "{{ host.name }}|{{ inventory.get_host(host.name).name }}|"
        "{{ state.inventory is sameas inventory }}|<raw>&\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    rendered: list[str] = []
    original = FakeConnector.put_file

    def upload(
        self: FakeConnector,
        filename_or_io: str | IOBase,
        remote_filename: str,
        **kwargs: Any,
    ) -> bool:
        if remote_filename == destination:
            assert isinstance(filename_or_io, IOBase)
            filename_or_io.seek(0)
            rendered.append(filename_or_io.read())
            filename_or_io.seek(0)
        return original(self, filename_or_io, remote_filename, **kwargs)

    monkeypatch.setattr(FakeConnector, "put_file", upload)

    def deploy() -> None:
        if deployment in (mosh.ensure, libvirt.ensure_daemon):
            with Firewall() as firewall:
                deployment(firewall=firewall, **deploy_kwargs)
        elif deployment is Firewall:
            with Firewall(**deploy_kwargs):
                pass
        else:
            deployment(**deploy_kwargs)

    add_deploy(state, deploy)
    run_ops(state)

    assert state.results[host].error_ops == 0
    header = "" if deployment is motd.ensure else "# Managed by mdinfra\n"
    assert rendered == [
        f"{interpreter}{header}BEGIN\n{host.name}|{host.name}|True|<raw>&\nEND\n"
    ]
