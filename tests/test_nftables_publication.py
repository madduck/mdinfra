"""Run the real activation helper with a fake nft command and temporary paths."""

import os
import subprocess  # nosec B404 -- runs generated scripts on temporary fixtures
from dataclasses import dataclass
from pathlib import Path
from shlex import quote

import pytest

from mdinfra.nftables import NFTABLES_DIR, RUNTIME_DIR, STATE_DIR
from tests import template_env


@dataclass(frozen=True)
class PolicyHost:
    """Paths and operations for a disposable policy fixture."""

    root: Path

    @property
    def draft(self) -> Path:
        """Return the editable policy directory."""
        return self.root / "etc"

    @property
    def runtime(self) -> Path:
        """Return the runtime selector directory."""
        return self.root / "run"

    @property
    def current(self) -> Path:
        """Return the persistent link to the last accepted policy."""
        return self.root / "state" / "current"

    def run(self, action: str, *, status: int = 0) -> None:
        """Run a policy helper action and compare its status."""
        result = subprocess.run(  # nosec B603
            [str(self.root / "policy"), action],
            env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        assert result.returncode == status, result.stderr

    def reboot(self) -> None:
        """Clear temporary selectors and start the unit's load action."""
        for path in self.runtime.iterdir():
            path.unlink()
        self.run("load")

    def set_rule(self, text: str) -> None:
        """Edit a local rule in the draft directory."""
        (self.draft / "local.d/local.nft").write_text(f"{text}\n", encoding="utf-8")

    def applied(self) -> str:
        """Return the contents last accepted by the fake nft command."""
        return (self.root / "applied").read_text(encoding="utf-8")


@pytest.fixture
def policy_host(tmp_path: Path) -> PolicyHost:
    """Provide a policy helper whose filesystem and commands stay in tmp_path."""
    host = PolicyHost(tmp_path)
    state = tmp_path / "state"
    for directory in (host.draft, host.runtime, state):
        directory.mkdir()
    (host.draft / "local.d").mkdir()
    (host.draft / "include.d").mkdir()
    (host.draft / "baseline.nft").write_text("baseline\n", encoding="utf-8")
    (host.draft / "ruleset.nft").write_text("complete\n", encoding="utf-8")
    host.set_rule("working rule")
    (host.draft / "include.d/generated.nft").write_text("generated\n", encoding="utf-8")
    fake_nft = tmp_path / "nft"
    fake_nft.write_text(
        f"""#!/bin/sh
set -eu
check=no
if [ "$1" = --check ]; then check=yes; shift; fi
[ "$1" = -f ]
if [ "$2" = ruleset.nft ]; then
    rule=$(cat local.d/local.nft)
    [ "$rule" != 'invalid syntax' ] || exit 61
    [ "$check" = yes ] || [ "$rule" != 'apply failure' ] || exit 62
fi
if [ "$check" = no ]; then
    if [ "$2" = ruleset.nft ]; then
        cat baseline.nft "$2" local.d/*.nft include.d/*.nft
    else
        cat "$2"
    fi >{quote(str(tmp_path / "applied"))}
fi
""",
        encoding="utf-8",
    )
    fake_nft.chmod(0o755)
    helper = tmp_path / "policy"
    source = template_env.get_template("nftables/policy.sh.j2").render()
    for original, replacement in (
        (NFTABLES_DIR, host.draft),
        (RUNTIME_DIR, host.runtime),
        (STATE_DIR, state),
        ("/usr/sbin/nft", fake_nft),
    ):
        source = source.replace(original, str(replacement))
    helper.write_text(source, encoding="utf-8")
    helper.chmod(0o755)
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(
        f'#!/bin/sh\n[ "$*" = "restart nftables.service" ] && '
        f"exec {quote(str(helper))} load\n",
        encoding="utf-8",
    )
    systemctl.chmod(0o755)
    return host


@pytest.mark.parametrize(
    "bad_rule,status", [("invalid syntax", 61), ("apply failure", 62)]
)
def test_reboot_uses_last_accepted_snapshot_after_failure(
    policy_host: PolicyHost, bad_rule: str, status: int
) -> None:
    """Load baseline on restart and ignore a failed draft after reboot."""
    host = policy_host
    host.reboot()
    assert host.applied() == "baseline\n"
    host.run("publish")
    accepted = host.current.readlink()
    original = host.applied()

    host.run("baseline")
    host.run("load")
    assert host.applied() == "baseline\n"
    host.set_rule(bad_rule)
    host.run("publish", status=status)
    assert host.current.readlink() == accepted
    assert set(accepted.parent.glob("policy.*")) == {accepted}
    assert (host.runtime / "active.nft").readlink() == host.draft / "baseline.nft"
    (host.draft / "baseline.nft").write_text("edited baseline\n", encoding="utf-8")
    host.reboot()
    assert host.applied() == original
    assert host.current.readlink() == accepted


def test_standalone_queue_is_applied_only_on_successful_load(
    policy_host: PolicyHost,
) -> None:
    """Retry an unapplied draft without publishing it before nft succeeds."""
    host = policy_host
    host.run("publish")
    first = host.current.readlink()
    host.run("queue")
    assert not (host.runtime / "pending").exists()
    host.run("restart-pending")

    host.set_rule("second rule")
    host.run("queue")
    assert (host.runtime / "pending").is_symlink()
    host.reboot()
    assert "working rule" in host.applied()
    assert host.current.readlink() == first

    host.run("queue")
    host.set_rule("changed after validation")
    host.run("restart-pending")
    assert "second rule" in host.applied()
    assert "changed after validation" not in host.applied()
    assert not first.exists()
    assert not (host.runtime / "pending").exists()

    host.set_rule("apply failure")
    host.run("queue")
    host.run("restart-pending", status=62)
    assert "second rule" in host.applied()
    assert not (host.runtime / "pending").exists()
