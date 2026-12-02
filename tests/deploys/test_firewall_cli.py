"""Exercise Pyinfra's CLI ordering with different requests on each fake host."""

import re
import subprocess  # nosec B404 -- only the fake connector executes operations
import sys
from pathlib import Path
from textwrap import indent

import pytest


@pytest.mark.parametrize("dry", [False, True])
@pytest.mark.parametrize("enforce_entire_ruleset", [False, True])
@pytest.mark.parametrize("nested", [False, True])
def test_cli_orders_heterogeneous_hosts(
    tmp_path: Path, dry: bool, enforce_entire_ruleset: bool, nested: bool
) -> None:
    """Share operations while keeping each host's files, callbacks, and order."""
    inventory = tmp_path / "inventory.py"
    inventory.write_text(
        "from mdinfra.nftables import POLICY_TOOL\n"
        'responses = {f"{POLICY_TOOL} publish": "policy-applied"}\n'
        'hosts = [(name, {"fake_delay": 0, "fake_delay_jitter": 0,\n'
        '                 "fake_responses": responses})\n'
        '         for name in ("@fake/one", "@fake/two",\n'
        '                      "@fake/three", "@fake/four")]\n',
        encoding="utf-8",
    )
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "example.conf.j2").write_text(
        "[Unit]\nDescription=Test firewall\n", encoding="utf-8"
    )
    deploy = tmp_path / "deploy.py"
    body = (
        f"with Firewall({{'enforce_entire_ruleset': {enforce_entire_ruleset}}})"
        " as firewall:\n"
        '    if host.name.endswith(("one", "three")):\n'
        "        with Sysctl() as sysctl:\n"
        "            syncthing.ensure(sysctl=sysctl, firewall=firewall)\n"
        "    else:\n"
        "        mosh.ensure(firewall=firewall)\n"
        "        libvirt.ensure_daemon({}, firewall=firewall)\n"
        '        firewall.register_service_drop_in("example.conf", '
        'template="example.conf.j2", context={})\n'
        '        if host.name.endswith("four"):\n'
        "            docker.ensure(firewall=firewall)\n"
        'server.shell(name="Run after the context", commands="true")\n'
    )
    if nested:
        body = '@deploy("configure_host")\ndef configure():\n' + indent(body, "    ")
        body += "\nconfigure()\n"
    deploy.write_text(
        "from pyinfra import host\n"
        "from pyinfra.api.deploy import deploy\n"
        "from pyinfra.operations import server\n"
        "from mdinfra.contexts import Firewall, Sysctl\n"
        "from mdinfra.deploys import docker, libvirt, mosh, syncthing\n" + body,
        encoding="utf-8",
    )
    command = [
        str(Path(sys.executable).with_name("pyinfra")),
        str(inventory),
        str(deploy),
        "--dry" if dry else "--yes",
        "--diff",
        "--debug",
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
    output = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", result.stderr)
    outer = "configure_host | " if nested else ""
    prefix = f"{outer}nftables | "
    apply = f"{prefix}Validate, apply, and select the complete firewall"
    restore = f"{prefix}Run firewall reload callbacks"
    write = f"{prefix}Write the complete firewall configuration"
    assert "/etc/mdinfra" not in output
    assert "/etc/nftables/mdinfra" not in output
    assert "Apply the baseline firewall" not in output
    assert "firewall | " not in output
    assert apply in output
    assert restore in output
    assert output.index(apply) < output.index(restore)
    for name, host_count in ((write, 4), (restore, 2)):
        hashes = re.findall(
            rf"Adding operation, .*{re.escape(name)}.*opHash=(\S+)", output
        )
        assert len(hashes) == host_count and len(set(hashes)) == 1, (name, hashes)
    created = re.findall(
        r"\[@fake/(\w+)\] +Will create /etc/nftables/include\.d/(\S+)",
        output,
    )
    for filename, hosts in (
        ("50-syncthing_sync.nft", {"one", "three"}),
        ("50-syncthing_discovery.nft", {"one", "three"}),
        ("20-docker.nft", {"four"}),
        ("20-libvirt.nft", {"two", "four"}),
        ("21-mosh.nft", {"two", "four"}),
    ):
        assert {host for host, path in created if path == filename} == hosts
    drop_in_dir = "/etc/systemd/system/nftables.service.d"
    create_dir = f"{prefix}Ensure {drop_in_dir} exists"
    directory_operations = re.findall(
        rf"Adding operation, \{{'([^']*Ensure {re.escape(drop_in_dir)} exists)'\}}",
        output,
    )
    assert directory_operations == [create_dir, create_dir]
    for path, hosts in (
        ("/etc/sysctl.d/50-syncthing.conf", {"one", "three"}),
        (f"{drop_in_dir}/example.conf", {"two", "four"}),
        (
            "/etc/systemd/system/mdinfra-nftables-reload-libvirtd.service",
            {"two", "four"},
        ),
        ("/etc/systemd/system/mdinfra-nftables-reload-docker.service", {"four"}),
    ):
        created = re.findall(rf"\[@fake/(\w+)\] +Will create {re.escape(path)}", output)
        assert set(created) == hosts
    restarts = re.findall(
        r"simulating command on @fake/(\w+): systemctl restart (.+)", output
    )
    if dry:
        assert restarts == []
    else:
        libvirt_unit = "mdinfra-nftables-reload-libvirtd.service"
        docker_unit = "mdinfra-nftables-reload-docker.service"
        assert sorted(restarts) == [
            ("four", f"{docker_unit} {libvirt_unit}"),
            ("two", libvirt_unit),
        ]
        operations = re.findall(r"--> Starting operation: ([^\n]*)", output)
        names = [name.strip() for name in operations]
        assert names.count(f"{outer}sysctl | Configure sysctl for syncthing") == 1
        assert names.count(f"{prefix}Install nftables") == 1
        assert names.count(f"{prefix}Write /etc/nftables/baseline.nft") == 1
        assert names.count(write) == 1
        assert names.count(restore) == 1
        assert not any("Write /etc/nftables/include.d/" in name for name in names)
        assert not any("Write /etc/nftables/ruleset.nft" in name for name in names)
        assert (
            names.index(f"{outer}mosh | Install mosh")
            < names.index(create_dir)
            < names.index(f"{prefix}Write the firewall units and drop-ins")
            < names.index(f"{prefix}Load the firewall units")
            < names.index(write)
            < names.index(apply)
            < names.index(f"{prefix}Ensure the firewall service is running")
            < names.index(restore)
            < names.index(f"{outer}Run after the context")
        )
