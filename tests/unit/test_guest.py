# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The guest identity is a validated immutable value, not account discovery."""

from dataclasses import FrozenInstanceError

import pytest

from terok_util import GuestIdentity


def test_default_guest_is_unchanged() -> None:
    """Existing images retain their conventional account."""
    assert GuestIdentity() == GuestIdentity("dev", "/home/dev", 1000, 1000)


def test_identity_keeps_independent_ids_and_home() -> None:
    """Neither the home nor primary GID is reconstructed from the username."""
    guest = GuestIdentity("builder", "/srv/work/user", 2301, 3402)
    assert (guest.home, guest.uid, guest.gid) == ("/srv/work/user", 2301, 3402)
    with pytest.raises(FrozenInstanceError):
        guest.uid = 42  # type: ignore[misc]


@pytest.mark.parametrize("name", ["", "-option", "123", "a:b", "a/b", "a b", "a\n"])
def test_invalid_login_names_are_rejected(name: str) -> None:
    """The account name must also be safe as an SSH login and account-tool argument."""
    with pytest.raises(ValueError, match="login name"):
        GuestIdentity(name=name)


@pytest.mark.parametrize(
    "home", ["", "relative", "/home/../root", "/home/./user", "/home/u/", "/a:b", "/a\0b"]
)
def test_invalid_home_paths_are_rejected(home: str) -> None:
    """Guest paths are absolute and unambiguous in mount specifications."""
    with pytest.raises(ValueError, match="absolute path"):
        GuestIdentity(home=home)


@pytest.mark.parametrize("field", ["uid", "gid"])
@pytest.mark.parametrize("value", [-1, 2**32 - 1, True, 1.5, "1000"])
def test_invalid_numeric_ids_are_rejected(field: str, value: object) -> None:
    """Linux's invalid-ID sentinel and loosely typed configuration are refused."""
    with pytest.raises(ValueError, match=f"Guest {field}"):
        GuestIdentity(**{field: value})  # type: ignore[arg-type]
