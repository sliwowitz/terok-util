# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Podman helpers shared by the terok packages.

Exposes helpers that spell podman arguments correctly for the host's
podman release: user-namespace mapping for rootless invocations, the
force-pull flag for image builds, and the base of a container's
``/etc/hosts``.
"""

from __future__ import annotations

import functools
import os
import subprocess  # nosec B404
import sys

from .guest import GuestIdentity
from .host_tools import require_host_tool

_KEEP_ID_UID_MIN = (4, 3)
"""First podman release that understands ``keep-id:uid=…`` customization."""

_PULL_POLICY_MIN = (4, 0)
"""First podman release whose ``build --pull`` accepts a policy string."""

_HOSTS_FILE_MIN = (5, 4)
"""First podman release whose ``run`` accepts ``--hosts-file``."""

_ID_SPAN = 65536
"""Container ID range the explicit maps cover — the standard rootless
allotment (the user's own ID plus 65535 subordinate IDs)."""

_DEFAULT_GUEST = GuestIdentity()


def podman_userns_args(*, guest: GuestIdentity = _DEFAULT_GUEST) -> list[str]:
    """Map the host operator to the selected guest's UID and primary GID.

    Returns an empty list when
    running as root — root podman runs in the host user namespace and
    has no need to remap.

    Podman releases older than 4.3 predate the ``keep-id:uid=…``
    customization; for those the same mapping is spelled out as explicit
    ``--uidmap``/``--gidmap`` triples, assuming the standard 65536-ID
    subordinate allotment.
    """
    if os.geteuid() == 0:
        return []
    if _podman_version() >= _KEEP_ID_UID_MIN:
        return [f"--userns=keep-id:uid={guest.uid},gid={guest.gid}"]
    return [
        arg
        for flag, target in (("--uidmap", guest.uid), ("--gidmap", guest.gid))
        for mapping in _explicit_id_map(target)
        for arg in (flag, mapping)
    ]


def _explicit_id_map(target: int) -> list[str]:
    """Place the operator at *target* in the legacy rootless ID allocation."""
    if target >= _ID_SPAN:
        raise ValueError(
            f"Guest ID {target} exceeds the legacy Podman mapping range 0..{_ID_SPAN - 1}; "
            "use Podman 4.3 or later with an adequate subordinate-ID allocation"
        )
    return [
        f"{container}:{host}:{count}"
        for container, host, count in (
            (0, 1, target),
            (target, 0, 1),
            (target + 1, target + 1, _ID_SPAN - target - 1),
        )
        if count
    ]


def podman_pull_always_args() -> list[str]:
    """Return the ``podman build`` flags that force re-pulling base images.

    Podman 4.0 turned ``--pull`` into a policy option (``--pull=always``);
    older releases take ``--pull`` as a boolean and reject the policy
    form outright, spelling the same request ``--pull-always`` instead.
    """
    if _podman_version() >= _PULL_POLICY_MIN:
        return ["--pull=always"]
    return ["--pull-always"]


def podman_hosts_file_args(base: str) -> list[str]:
    """Return the ``podman run`` flags that set the base of the container's ``/etc/hosts``.

    Podman builds that file from a base file.  Its default base is the
    host's ``/etc/hosts``, which copies private host names into the
    container.  Podman older than 5.4 has no way to change the base per
    container: this returns no flags there, and tells the operator.

    Args:
        base: A ``--hosts-file`` value: ``none``, ``image``, or an absolute host path.
    """
    if _podman_version() < _HOSTS_FILE_MIN:
        print("Podman is older than 5.4: containers copy the host's /etc/hosts.", file=sys.stderr)
        return []
    return ["--hosts-file", base]


def _podman_version() -> tuple[int, int]:
    """Version of the currently selected host Podman as ``(major, minor)``.

    Any probe failure — podman missing, unresponsive, or an unparseable
    version string — reports the modern baseline, so the caller's own
    podman invocation (not this probe) produces the user-facing error.
    """
    try:
        return _version_for_executable(require_host_tool("podman"))
    except (OSError, subprocess.SubprocessError, ValueError):
        return _HOSTS_FILE_MIN


@functools.cache
def _version_for_executable(binary: str) -> tuple[int, int]:
    """Cache the version probe, not the host executable lookup."""
    out = subprocess.run(  # nosec B603
        [binary, "version", "--format", "{{.Client.Version}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    ).stdout
    major, minor = out.strip().split(".")[:2]
    return (int(major), int(minor))


__all__ = ["podman_hosts_file_args", "podman_pull_always_args", "podman_userns_args"]
