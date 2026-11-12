"""Install Syncthing and its nftables rules without managing its service."""

from pyinfra.api.deploy import deploy
from pyinfra.operations import apt, files, systemd

from ..nftables import INCLUDE_DIR
from ..util import get_template_loader, get_template_path


@deploy()
def ensure(input_new_chain: str = "input_new", table_name: str = "filter") -> None:
    """Install Syncthing and accept TCP 22000 and UDP 21027 for both IP families.

    Install a firewall scaffold that routes incoming traffic to the configured
    chain before this deployment. Restart nftables when the include changes.
    Keep ``nftables.enforce_include_dir`` false to preserve the include on
    subsequent nftables deployments. Host data are not read.

    This deployment does not manage a Syncthing service.

    Args:
        input_new_chain: Existing chain that handles new incoming traffic.
        table_name: The name of the inet table that contains the chain.
    """
    apt.packages(name="Install Syncthing", packages="syncthing", _sudo=True)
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
        name="Write the Syncthing firewall rules",
        src=get_template_path("syncthing/rule.j2"),
        dest=f"{INCLUDE_DIR}/50-syncthing.nft",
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
        input_new_chain=input_new_chain,
        table_name=table_name,
        _sudo=True,
    )
    systemd.service(
        name="Reload the Syncthing firewall rules",
        service="nftables.service",
        restarted=rule.will_change,
        _sudo=True,
    )
