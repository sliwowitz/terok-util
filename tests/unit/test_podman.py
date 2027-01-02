# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for the version-aware podman argument helpers."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from terok_util import GuestIdentity
from terok_util.podman import (
    _version_for_executable,
    podman_hosts_file_args,
    podman_pull_always_args,
    podman_userns_args,
)

pytestmark = pytest.mark.usefixtures("host_podman")

KEEP_ID_ARGS = ["--userns=keep-id:uid=1000,gid=1000"]

EXPLICIT_MAP_ARGS = [
    *("--uidmap", "0:1:1000", "--uidmap", "1000:0:1", "--uidmap", "1001:1001:64535"),
    *("--gidmap", "0:1:1000", "--gidmap", "1000:0:1", "--gidmap", "1001:1001:64535"),
]


@pytest.fixture(autouse=True)
def _fresh_version_probe():
    """Reset the cached podman version around every test."""
    _version_for_executable.cache_clear()
    yield
    _version_for_executable.cache_clear()


def _probe_result(version: str) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["podman"], returncode=0, stdout=f"{version}\n")


class TestPodmanUsernsArgs:
    """``podman_userns_args`` returns mapping args only rootless."""

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("5.2.1"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_rootless_emits_keep_id(self, _euid, _run) -> None:
        """Non-zero euid on a modern podman yields the keep-id flag."""
        assert podman_userns_args() == KEEP_ID_ARGS

    @patch("terok_util.podman.os.geteuid", return_value=0)
    def test_root_emits_nothing(self, _euid) -> None:
        """Running as root yields no extra args."""
        assert podman_userns_args() == []

    @patch("terok_util.podman._podman_version", return_value=(5, 2))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_guest_ids_are_independent(self, _euid, _version) -> None:
        """Both namespace mappings follow the image, not its username or host IDs."""
        guest = GuestIdentity("builder", "/srv/build", 2301, 3402)
        assert podman_userns_args(guest=guest) == ["--userns=keep-id:uid=2301,gid=3402"]

    @patch("terok_util.podman._podman_version", return_value=(3, 4))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_legacy_maps_use_distinct_uid_and_gid(self, _euid, _version) -> None:
        """The explicit fallback does not reuse the UID map for the primary group."""
        args = podman_userns_args(guest=GuestIdentity(uid=2301, gid=3402))
        assert args == [
            "--uidmap",
            "0:1:2301",
            "--uidmap",
            "2301:0:1",
            "--uidmap",
            "2302:2302:63234",
            "--gidmap",
            "0:1:3402",
            "--gidmap",
            "3402:0:1",
            "--gidmap",
            "3403:3403:62133",
        ]

    @patch("terok_util.podman._podman_version", return_value=(3, 4))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_legacy_boundaries_skip_empty_spans(self, _euid, _version) -> None:
        """First and last mapped IDs produce valid nonempty triples only."""
        assert podman_userns_args(guest=GuestIdentity(uid=0, gid=65535)) == [
            "--uidmap",
            "0:0:1",
            "--uidmap",
            "1:1:65535",
            "--gidmap",
            "0:1:65535",
            "--gidmap",
            "65535:0:1",
        ]

    @patch("terok_util.podman._podman_version", return_value=(3, 4))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_legacy_out_of_range_ids_fail_clearly(self, _euid, _version) -> None:
        """A mapping the old spelling cannot express never falls back to another user."""
        with pytest.raises(ValueError, match="legacy Podman mapping range"):
            podman_userns_args(guest=GuestIdentity(gid=65536))

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("3.4.4"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_pre_43_podman_gets_explicit_maps(self, _euid, _run) -> None:
        """Podman < 4.3 predates keep-id:uid= — explicit map triples instead."""
        assert podman_userns_args() == EXPLICIT_MAP_ARGS

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("4.3.0"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_43_boundary_gets_keep_id(self, _euid, _run) -> None:
        """Podman 4.3 is the first release with keep-id:uid= support."""
        assert podman_userns_args() == KEEP_ID_ARGS

    @patch("terok_util.podman.subprocess.run", side_effect=FileNotFoundError("podman"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_probe_failure_assumes_modern(self, _euid, _run) -> None:
        """A missing podman falls back to keep-id — its own error surfaces later."""
        assert podman_userns_args() == KEEP_ID_ARGS

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("noise"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_unparseable_version_assumes_modern(self, _euid, _run) -> None:
        """Garbage version output falls back to keep-id."""
        assert podman_userns_args() == KEEP_ID_ARGS

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("4.9.3"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_probe_runs_once(self, _euid, run) -> None:
        """The version probe result is cached across calls."""
        podman_userns_args()
        podman_userns_args()
        assert run.call_count == 1

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("4.9.3"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_probe_uses_current_host_path(self, _euid, run, host_podman: Path) -> None:
        """The version probe executes the same absolute tool as normal launches."""
        podman_userns_args()
        assert run.call_args.args[0][0] == str(host_podman)

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("3.4.4"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_changed_path_rechecks_version(self, _euid, run, monkeypatch, host_podman) -> None:
        """A cached version never bypasses changed executable-search policy."""
        assert podman_userns_args() == EXPLICIT_MAP_ARGS
        monkeypatch.chdir(host_podman.parent)
        monkeypatch.setenv("PATH", ".:")
        assert podman_userns_args() == KEEP_ID_ARGS
        assert run.call_count == 1

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("3.4.4"))
    @patch("terok_util.podman.os.geteuid", return_value=1000)
    def test_new_tool_rechecks_version(self, _euid, run, host_podman) -> None:
        """A tool installed after a missing-tool probe is discovered on the same PATH."""
        host_podman.unlink()
        assert podman_userns_args() == KEEP_ID_ARGS
        host_podman.touch(mode=0o700)
        assert podman_userns_args() == EXPLICIT_MAP_ARGS
        assert run.call_count == 1


class TestPodmanPullAlwaysArgs:
    """``podman_pull_always_args`` picks the spelling the host podman accepts."""

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("5.2.1"))
    def test_modern_podman_gets_pull_policy(self, _run) -> None:
        """Podman >= 4.0 takes the policy form."""
        assert podman_pull_always_args() == ["--pull=always"]

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("3.4.4"))
    def test_pre_40_podman_gets_boolean_flag(self, _run) -> None:
        """Podman 3.x rejects ``--pull=always`` — the boolean flag instead."""
        assert podman_pull_always_args() == ["--pull-always"]

    @patch("terok_util.podman.subprocess.run", return_value=_probe_result("4.0.0"))
    def test_40_boundary_gets_pull_policy(self, _run) -> None:
        """Podman 4.0 is the first release with the ``--pull`` policy option."""
        assert podman_pull_always_args() == ["--pull=always"]

    @patch("terok_util.podman.subprocess.run", side_effect=FileNotFoundError("podman"))
    def test_probe_failure_assumes_modern(self, _run) -> None:
        """A missing podman falls back to the policy form — its own error surfaces later."""
        assert podman_pull_always_args() == ["--pull=always"]


class TestPodmanHostsFileArgs:
    """``podman_hosts_file_args`` passes the base through on podman that has the flag."""

    @pytest.mark.parametrize("version", ["5.4.0", "5.8.1", "6.0.0"])
    def test_supported_podman_gets_the_flag(self, version: str) -> None:
        """Podman 5.4 and later receive the base unchanged."""
        with patch("terok_util.podman.subprocess.run", return_value=_probe_result(version)):
            assert podman_hosts_file_args("none") == ["--hosts-file", "none"]

    def test_base_is_passed_verbatim(self) -> None:
        """Any operator-chosen value reaches podman unchanged."""
        with patch("terok_util.podman.subprocess.run", return_value=_probe_result("5.4.0")):
            assert podman_hosts_file_args("/etc/hosts") == ["--hosts-file", "/etc/hosts"]

    @pytest.mark.parametrize(
        "probe",
        [{"return_value": _probe_result("noise")}, {"side_effect": FileNotFoundError("podman")}],
        ids=["unparseable", "missing"],
    )
    def test_failed_probe_keeps_the_flag(self, probe: dict) -> None:
        """An unknown version never drops the flag: podman itself reports a real problem."""
        with patch("terok_util.podman.subprocess.run", **probe):
            assert podman_hosts_file_args("none") == ["--hosts-file", "none"]

    def test_older_podman_gets_no_flag_and_a_notice(self, capsys) -> None:
        """Podman 5.3 would reject the flag, so the operator gets a notice instead."""
        with patch("terok_util.podman.subprocess.run", return_value=_probe_result("5.3.2")):
            assert podman_hosts_file_args("none") == []
        assert "/etc/hosts" in capsys.readouterr().err
