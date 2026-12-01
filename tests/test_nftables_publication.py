"""Run the real activation helper with a fake nft command and temporary paths."""

import os
import subprocess  # nosec B404 -- runs generated scripts on temporary fixtures
from dataclasses import dataclass
from pathlib import Path
from shlex import quote

import pytest

from mdinfra.nftables import (
    NFTABLES_DIR,
    RUNTIME_DIR,
    STATE_DIR,
    NftablesConfig,
    bootstrap_files,
)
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

    def run(self, action: str, *callbacks: str, status: int = 0) -> str:
        """Run a policy helper action, compare its status and return its output."""
        result = subprocess.run(  # nosec B603
            [str(self.root / "policy"), action, *callbacks],
            env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        assert result.returncode == status, result.stderr
        return result.stdout.strip()

    def reboot(self, *callbacks: str) -> None:
        """Clear the runtime marker and start the service."""
        for path in self.runtime.iterdir():
            path.unlink()
        self.run("start", *callbacks)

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
applied={quote(str(tmp_path / "applied"))}
printf '%s\\n' "$*" >>{quote(str(tmp_path / "calls"))}
if [ "$*" = 'list table inet test_filter' ]; then
    test -f "$applied"
    exit
fi
check=no
if [ "$1" = --check ]; then check=yes; shift; fi
[ "$1" = -f ]
if [ "$2" = ruleset.nft ]; then
    rule=$(cat local.d/local.nft)
    [ "$rule" != 'invalid syntax' ] || exit 61
    [ ! -e {quote(str(tmp_path / "validation-failure"))} ] || exit 61
    [ "$check" = yes ] || [ "$rule" != 'apply failure' ] || exit 62
fi
if [ "$check" = no ]; then
    if [ "$2" = ruleset.nft ]; then
        cat baseline.nft "$2" local.d/*.nft include.d/*.nft
    else
        cat "$2"
    fi >"$applied"
fi
""",
        encoding="utf-8",
    )
    fake_nft.chmod(0o755)
    systemctl = tmp_path / "systemctl"
    applied = quote(str(tmp_path / "applied"))
    callbacks = quote(str(tmp_path / "callbacks"))
    systemctl.write_text(
        "#!/bin/sh\nset -eu\n"
        f"test -f {applied}\n"
        f"printf '%s\\n' \"$*\" >>{callbacks}\n"
        f"cat {applied} >>{callbacks}\n",
        encoding="utf-8",
    )
    systemctl.chmod(0o755)
    helper = tmp_path / "policy"
    _, managed, _ = bootstrap_files(NftablesConfig(table_name="test_filter"))
    source = template_env.get_template(managed.template).render(**managed.context)
    for original, replacement in (
        (NFTABLES_DIR, host.draft),
        (RUNTIME_DIR, host.runtime),
        (STATE_DIR, state),
        ("/usr/sbin/nft", fake_nft),
    ):
        source = source.replace(original, str(replacement))
    helper.write_text(source, encoding="utf-8")
    helper.chmod(0o755)
    return host


@pytest.mark.parametrize("action", ["publish", "reload"])
@pytest.mark.parametrize(
    "bad_rule,status", [("invalid syntax", 61), ("apply failure", 62)]
)
def test_reboot_uses_last_accepted_snapshot_after_failure(
    policy_host: PolicyHost, action: str, bad_rule: str, status: int
) -> None:
    """Leave the live policy and the last accepted snapshot in place on failure."""
    host = policy_host
    host.reboot()
    assert host.applied() == "baseline\n"
    host.run("publish")
    accepted = host.current.readlink()
    original = host.applied()

    host.set_rule(bad_rule)
    assert host.run("check-current") == ""
    host.run(action, "test-callback.service", status=status)
    assert not (host.root / "callbacks").exists()
    assert host.applied() == original
    assert host.current.readlink() == accepted
    assert set(accepted.parent.glob("policy.*")) == {accepted}
    host.run("load")
    assert host.applied() == original
    (host.draft / "baseline.nft").write_text("edited baseline\n", encoding="utf-8")
    host.reboot()
    assert host.applied() == original
    assert host.current.readlink() == accepted


def test_start_after_publish_does_not_load_twice(policy_host: PolicyHost) -> None:
    """Start the service without loading a policy that publication just applied."""
    host = policy_host
    host.run("publish")
    applied = host.root / "applied"
    applied.write_text("runtime state\n", encoding="utf-8")
    host.run("start", "test-callback.service")
    assert host.applied() == "runtime state\n"
    log = host.root / "callbacks"
    assert not log.exists()
    host.reboot("test-callback.service")
    assert "working rule" in host.applied()
    assert log.read_text(encoding="utf-8") == (
        "--no-block restart test-callback.service\n" + host.applied()
    )


def test_unchanged_policy_is_verified_without_reloading(
    policy_host: PolicyHost,
) -> None:
    """Preserve the accepted snapshot and live state when the policy matches."""
    host = policy_host
    assert host.run("publish") == "policy-applied"
    accepted = host.current.readlink()
    (host.root / "applied").write_text("runtime state\n", encoding="utf-8")
    calls = host.root / "calls"
    calls.unlink()

    assert host.run("check-current") == "policy-current"
    assert calls.read_text(encoding="utf-8").splitlines() == [
        "list table inet test_filter",
        "--check -f ruleset.nft",
    ]
    assert host.run("publish") == ""
    assert host.applied() == "runtime state\n"
    assert host.current.readlink() == accepted
    assert set(accepted.parent.glob("policy.*")) == {accepted}


def test_reload_accepts_local_edits_for_next_boot(policy_host: PolicyHost) -> None:
    """Apply local edits and use the accepted copy on the next boot."""
    host = policy_host
    host.run("publish")
    host.set_rule("new local rule")
    host.run("reload", "first-callback.service", "second-callback.service")
    assert "new local rule" in host.applied()
    assert (host.root / "callbacks").read_text(encoding="utf-8") == (
        "--no-block restart first-callback.service second-callback.service\n"
        + host.applied()
    )

    host.set_rule("unaccepted local rule")
    host.reboot()
    assert "new local rule" in host.applied()
    assert "unaccepted local rule" not in host.applied()


def test_reload_repairs_live_rules_even_if_files_are_unchanged(
    policy_host: PolicyHost,
) -> None:
    """Validate and load exactly once even when the draft matches the snapshot."""
    host = policy_host
    host.run("publish")
    original = host.applied()
    (host.root / "applied").write_text("manual live edit\n", encoding="utf-8")
    calls = host.root / "calls"
    calls.unlink()

    host.run("reload")
    assert host.applied() == original
    assert calls.read_text(encoding="utf-8").splitlines() == [
        "--check -f ruleset.nft",
        "-f ruleset.nft",
    ]


def test_matching_snapshot_must_pass_validation(policy_host: PolicyHost) -> None:
    """Require validation even when the files and active marker match."""
    host = policy_host
    host.run("publish")
    accepted = host.current.readlink()
    original = host.applied()
    (host.root / "validation-failure").touch()

    assert host.run("check-current") == ""
    host.run("publish", status=61)
    assert host.applied() == original
    assert host.current.readlink() == accepted


@pytest.mark.parametrize("missing", ["run/active.nft", "applied"])
def test_unchanged_policy_loads_if_not_known_active(
    policy_host: PolicyHost, missing: str
) -> None:
    """Reapply if the runtime marker or the managed table is missing."""
    host = policy_host
    host.run("publish")
    original = host.applied()
    (host.root / missing).unlink()
    assert host.run("check-current") == ""
    assert host.run("publish") == "policy-applied"
    assert host.applied() == original


def test_removing_an_include_triggers_a_load(policy_host: PolicyHost) -> None:
    """Treat an include removal as a policy change."""
    host = policy_host
    stale = host.draft / "include.d/stale.nft"
    stale.write_text("stale rule\n", encoding="utf-8")
    host.run("publish")
    assert "stale rule" in host.applied()
    stale.unlink()
    assert host.run("check-current") == ""
    assert host.run("publish") == "policy-applied"
    assert "stale rule" not in host.applied()


def test_publish_replaces_snapshot_only_after_successful_load(
    policy_host: PolicyHost,
) -> None:
    """Publish a private copy and remove the previous snapshot."""
    host = policy_host
    host.run("publish")
    first = host.current.readlink()
    host.set_rule("second rule")
    assert host.run("check-current") == ""
    assert host.run("publish") == "policy-applied"
    assert host.current.readlink() != first
    assert not first.exists()
    host.set_rule("changed after validation")
    host.run("load")
    assert "second rule" in host.applied()
    assert "changed after validation" not in host.applied()
