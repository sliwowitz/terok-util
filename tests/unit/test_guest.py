# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The guest identity is a validated immutable value, not account discovery."""

from dataclasses import FrozenInstanceError

import pytest

from terok_util import GuestIdentity


def test_image_labels_round_trip() -> None:
    """The selected account survives image metadata without losing distinct IDs."""
    guest = GuestIdentity("builder", "/srv/build", 2301, 3402)
    labels = guest.labels() | {"unrelated": "ignored"}
    assert labels["ai.terok.guest.uid"] == "2301"
    assert GuestIdentity.from_labels(labels) == guest


def test_unstamped_images_keep_default_guest() -> None:
    """Old native images remain readable until the operator rebuilds them."""
    assert GuestIdentity.from_labels({"unrelated": "ignored"}) == GuestIdentity()


def test_partial_guest_labels_are_rejected() -> None:
    """Missing numeric metadata is not filled from another account."""
    with pytest.raises(ValueError, match="Incomplete"):
        GuestIdentity.from_labels({"ai.terok.guest.name": "builder"})


@pytest.mark.parametrize("value", ["not-an-id", "-1", "4294967295"])
def test_invalid_guest_label_ids_are_rejected(value: str) -> None:
    """Malformed and out-of-range IDs fail at the image boundary."""
    with pytest.raises(ValueError, match="Invalid guest identity image labels"):
        GuestIdentity.from_labels(GuestIdentity().labels() | {"ai.terok.guest.uid": value})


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
