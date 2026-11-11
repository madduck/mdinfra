"""Install mosh and its firewall rule for known SSH sources."""

from __future__ import annotations

from typing import Any

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, files, systemd

from ..nftables import INCLUDE_DIR, NftablesConfig
from ..util import get_template_loader, get_template_path


@deploy()
def ensure(nftables: dict[str, Any] | None = None) -> None:
    """Install mosh and allow its UDP ports for recorded SSH sources.

    Run ``mdinfra.deploys.nftables.ensure`` first to install the firewall
    scaffold and SSH rule. The mosh rule uses ``nftables.table_name`` and
    restarts nftables when it changes, unless ``nftables.autoreload`` is false.
    Keep ``nftables.enforce_include_dir`` false to preserve the mosh include.

    Args:
        nftables: The firewall settings passed to the nftables deployment.
            Omitted or empty settings use the built-in defaults.
            Host data are not read.

    Raises:
        ValueError: If ``nftables.accept_incoming_ssh`` is false.
    """
    config = NftablesConfig.from_host_data(nftables or {})
    if not config.accept_incoming_ssh:
        raise ValueError(
            "mosh requires nftables.accept_incoming_ssh, "
            "because its firewall rule uses the source addresses recorded by SSH"
        )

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
        config=config,
        _sudo=True,
    )
    systemd.service(
        name="Reload the mosh firewall rule",
        service="nftables.service",
        restarted=rule.will_change and config.autoreload,
        _sudo=True,
    )
