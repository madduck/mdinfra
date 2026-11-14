"""Exercise Pyinfra's CLI ordering with different requests on each fake host."""

import subprocess  # nosec B404 -- only the fake connector executes operations
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("dry", [False, True])
def test_cli_orders_heterogeneous_hosts(tmp_path: Path, dry: bool) -> None:
    """Keep both policy boundaries ordered with host-specific service lists."""
    inventory = tmp_path / "inventory.py"
    inventory.write_text(
        'hosts = [(name, {"fake_delay": 0, "fake_delay_jitter": 0})\n'
        '         for name in ("@fake/one", "@fake/two")]\n',
        encoding="utf-8",
    )
    deploy = tmp_path / "deploy.py"
    deploy.write_text(
        "from pyinfra import host\n"
        "from mdinfra.firewall import Firewall\n"
        "from mdinfra.deploys import mosh, syncthing, libvirt\n"
        "with Firewall() as firewall:\n"
        '    if host.name.endswith("one"):\n'
        "        syncthing.ensure(firewall=firewall)\n"
        "    else:\n"
        "        mosh.ensure(firewall=firewall)\n"
        "        libvirt.ensure_daemon({}, firewall=firewall)\n",
        encoding="utf-8",
    )
    command = [
        str(Path(sys.executable).with_name("pyinfra")),
        str(inventory),
        str(deploy),
        "--dry" if dry else "--yes",
    ]
    result = subprocess.run(  # nosec B603 -- fixed executable and temporary inputs
        command,
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Apply the baseline firewall" in result.stderr
    assert "Validate, apply, and persist the complete firewall" in result.stderr
    assert "Restore active libvirt bridges" in result.stderr
