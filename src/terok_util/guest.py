# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The image-selected account shared by builders and container runtimes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

_LOGIN_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\$?")
_MAX_ID = 2**32 - 2


@dataclass(frozen=True)
class GuestIdentity:
    """One resolved guest account, independent of the host and bootstrap user.

    Builders verify these values against the image's account database. Runtimes
    use the same numeric IDs for process ownership and host-user mappings; the
    primary group need not have the same name or numeric ID as the user.
    """

    name: str = "dev"
    home: str = "/home/dev"
    uid: int = 1000
    gid: int = 1000

    def __post_init__(self) -> None:
        """Reject values that cannot safely identify a Linux guest account."""
        if not isinstance(self.name, str) or not _LOGIN_NAME.fullmatch(self.name):
            raise ValueError(f"Invalid guest login name: {self.name!r}")
        if (
            not isinstance(self.home, str)
            or not self.home.startswith("/")
            or any(c in self.home for c in "\0\n\r:")
            or ".." in PurePosixPath(self.home).parts
            or str(PurePosixPath(self.home)) != self.home
        ):
            raise ValueError(f"Guest home must be a normalized absolute path: {self.home!r}")
        for field in ("uid", "gid"):
            value = getattr(self, field)
            if type(value) is not int or not 0 <= value <= _MAX_ID:
                raise ValueError(f"Guest {field} must be an integer between 0 and {_MAX_ID}")


__all__ = ["GuestIdentity"]
