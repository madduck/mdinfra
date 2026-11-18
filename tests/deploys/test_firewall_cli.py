"""Exercise Pyinfra's CLI ordering with different requests on each fake host."""

import re
import subprocess  # nosec B404 -- only the fake connector executes operations
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("dry", [False, True])
@pytest.mark.parametrize("enforce_entire_ruleset", [False, True])
def test_cli_orders_heterogeneous_hosts(
    tmp_path: Path, dry: bool, enforce_entire_ruleset: bool
) -> None:
    """Keep final policy application ordered with host-specific service lists."""
    inventory = tmp_path / "inventory.py"
    inventory.write_text(
        'hosts = [(name, {"fake_delay": 0, "fake_delay_jitter": 0})\n'
        '         for name in ("@fake/one", "@fake/two",\n'
        '                      "@fake/three", "@fake/four")]\n',
        encoding="utf-8",
    )
    deploy = tmp_path / "deploy.py"
    deploy.write_text(
        "from pyinfra import host\n"
        "from mdinfra.firewall import Firewall\n"
        "from mdinfra.deploys import mosh, syncthing, libvirt\n"
        f"with Firewall({{'enforce_entire_ruleset': {enforce_entire_ruleset}}})"
        " as firewall:\n"
        '    if host.name.endswith(("one", "three")):\n'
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
        "--diff",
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
    assert "Apply the baseline firewall" not in result.stderr
    assert "Validate, apply, and select the complete firewall" in result.stderr
    assert "Restore the libvirt firewall integration" in result.stderr
    assert result.stderr.index(
        "Validate, apply, and select the complete firewall"
    ) < result.stderr.index("Restore the libvirt firewall integration")
    assert "Write the complete firewall configuration" in result.stderr
    for filename in ("50-syncthing_sync.nft", "20-libvirt.nft", "21-mosh.nft"):
        assert filename in result.stderr
    if not dry:
        output = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", result.stderr)
        operations = re.findall(r"--> Starting operation: ([^\n]*)", output)
        names = [name.strip() for name in operations]
        assert names.count("Install nftables") == 1
        assert names.count("Write /etc/nftables/baseline.nft") == 1
        assert names.count("Write the complete firewall configuration") == 1
        assert not any("Write /etc/nftables/include.d/" in name for name in names)
        assert not any("Write /etc/nftables/ruleset.nft" in name for name in names)
        assert (
            names.index("Write the complete firewall configuration")
            < names.index("Validate, apply, and select the complete firewall")
            < names.index("Ensure the firewall service is running")
        )
