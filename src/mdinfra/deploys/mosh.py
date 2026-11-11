"""Install mosh and its firewall rule, with optional SSH source filtering."""

from __future__ import annotations

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, files, systemd

from ..nftables import INCLUDE_DIR
from ..util import get_template_loader, get_template_path


@deploy()
def ensure(
    require_ssh_connection: bool = True,
    table_name: str = "filter",
    input_chain_name: str = "input_new",
    portrange: tuple[int, int] = (60000, 61000),
) -> None:
    """Install mosh and allow its UDP ports, optionally for known SSH sources.

    Install a firewall scaffold that uses the configured table and input chain
    before this deployment. With SSH filtering enabled, an SSH rule must record
    source addresses in the shared sets. This deployment declares those sets
    without replacing existing sets or their contents.

    Restart nftables when the mosh rule changes. Keep
    ``nftables.enforce_include_dir`` false in the nftables deployment to preserve
    the mosh include. Host data are not read.

    Args:
        require_ssh_connection: Accept only sources recorded in the
            ``recent_ssh_connections4`` and ``recent_ssh_connections6`` sets.
            If false, accept traffic from any source.
        table_name: The name of the inet table for the mosh rule.
        input_chain_name: The input chain to extend in the configured table.
        portrange: The inclusive lower and upper UDP port numbers.
    """
    apt.packages(name="Install mosh", packages="mosh", _sudo=True)
    files.directory(
        name=f"Ensure {INCLUDE_DIR} exists",
        path=INCLUDE_DIR,
        user="root",
        group="adm",
        mode="0770",
        _sudo=True,
    )
    loader = get_template_loader()
    # pyinfra does not use the Jinja loader to resolve src.
    # TODO: remove once https://github.com/pyinfra-dev/pyinfra/issues/2055 is fixed
    rule = files.template(
        name="Write the mosh firewall rule",
        src=get_template_path("mosh/rule.j2"),
        dest=f"{INCLUDE_DIR}/21-mosh.nft",
        user="root",
        group="adm",
        mode="0660",
        create_remote_dir=False,
        jinja_env_kwargs={
            "loader": loader,
            "autoescape": False,
            "trim_blocks": True,
            "lstrip_blocks": True,
        },
        require_ssh_connection=require_ssh_connection,
        table_name=table_name,
        input_chain_name=input_chain_name,
        portrange=portrange,
        _sudo=True,
    )
    systemd.service(
        name="Reload the mosh firewall rule",
        service="nftables.service",
        restarted=rule.will_change,
        _sudo=True,
    )
