"""Fake nftables host shared by both deploy modes' tests."""

from __future__ import annotations

import hashlib
import re
from typing import Any, cast

from pyinfra.api.config import Config
from pyinfra.api.connect import connect_all
from pyinfra.api.inventory import Inventory
from pyinfra.api.state import State
from pyinfra.connectors.fake import FakeConnector

HOST = "@fake/nftables"


def fake_state(
    found: str = "",
    contents: dict[str, str] | None = None,
    *,
    installed: bool = False,
) -> State:
    """Connect a fake host that reports installed packages and remote files.

    Args:
        found: The output of the ``find`` command.
        contents: Current file contents by remote path.
        installed: Whether nftables is already installed.

    Returns:
        A connected state with one fake host.
    """
    responses: dict[Any, Any] = {
        "dpkg --version": "dpkg",
        "dpkg -l": "ii  nftables  1.1.0  amd64  nftables" if installed else "",
        "systemctl show --all --property Id --property SubState": (
            "Id=nftables.service\nSubState=running"
        ),
        "systemctl": "inactive",
        "find": found,
    }
    for path, content in (contents or {}).items():
        checksum = hashlib.sha1(content.encode(), usedforsecurity=False).hexdigest()
        responses[f"sha1sum {path}"] = f"{checksum}  {path}"
        group, mode = (
            ("root", "-rw-r--r--")
            if path.endswith(".service")
            else ("adm", "-rw-rw----")
        )
        responses[re.compile(rf"stat .*{re.escape(path)}")] = (
            f"user=root group={group} mode={mode} "
            f"atime=0 mtime=0 ctime=0 size={len(content.encode())} '{path}'"
        )
    if contents:
        responses[re.compile(r"stat .* /run/nftables/active\.nft")] = (
            "user=root group=root mode=lrwxrwxrwx "
            "atime=0 mtime=0 ctime=0 size=25 "
            "'/run/nftables/active.nft' -> '/etc/nftables/ruleset.nft'"
        )
    if found:
        responses[re.compile(rf"stat .*{re.escape(found)}")] = (
            f"user=root group=adm mode=-rw-r--r-- "
            f"atime=0 mtime=0 ctime=0 size=0 '{found}'"
        )
    inventory = Inventory(  # type: ignore[no-untyped-call]
        (
            [
                (
                    HOST,
                    {
                        "fake_responses": responses,
                        "fake_delay": 0,
                        "fake_delay_jitter": 0,
                        "nftables": {"unexpected_host_data": True},
                    },
                )
            ],
            {},
        )
    )
    state = State(inventory, Config())  # type: ignore[no-untyped-call]
    connect_all(state)
    return state


def executed_commands(state: State) -> list[str]:
    """Return the commands that the fake host executed."""
    return cast(
        FakeConnector, state.inventory.get_host(HOST).connector
    ).executed_commands
