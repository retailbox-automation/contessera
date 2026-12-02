"""safety.py: safety number (§13): symmetry, format, sensitivity to all 4 keys."""

import hashlib
import re

import pytest

from agentpost_client.crypto import Identity, safety_number
from agentpost_client.crypto.safety import digest_to_safety_digits, safety_input

A = Identity.generate("alice-agent", "https://x")
B = Identity.generate("bob-agent", "https://x")

FORMAT_RE = re.compile(r"^\d{5}( \d{5}){5}$")  # 6 groups of 5 digits separated by spaces (§13 item 8)


def test_safety_number_symmetric():
    """Both sides, computing independently, MUST get the same string."""
    n_ab = safety_number(A.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk)
    n_ba = safety_number(B.sign_pk, B.dh_pk, A.sign_pk, A.dh_pk)
    assert n_ab == n_ba


def test_safety_number_format():
    n = safety_number(A.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk)
    assert FORMAT_RE.fullmatch(n)
    assert len(n) == 35  # 30 digits + 5 spaces


def test_safety_number_depends_on_each_of_four_keys():
    base = safety_number(A.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk)
    c = Identity.generate("carol-agent", "https://x")
    # §13: the input covers BOTH keys of each side, so swapping x25519 changes the code too
    assert safety_number(c.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk) != base
    assert safety_number(A.sign_pk, c.dh_pk, B.sign_pk, B.dh_pk) != base
    assert safety_number(A.sign_pk, A.dh_pk, c.sign_pk, B.dh_pk) != base
    assert safety_number(A.sign_pk, A.dh_pk, B.sign_pk, c.dh_pk) != base


def test_safety_input_structure_and_ordering():
    inp = safety_input(A.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk)
    assert len(inp) == 128  # two 64-byte blocks
    block_a = A.sign_pk + A.dh_pk
    block_b = B.sign_pk + B.dh_pk
    lo, hi = sorted((block_a, block_b))
    assert inp == lo + hi  # the smaller block first (memcmp order, §13 items 2–3)


def test_safety_digits_computation_matches_spec_steps():
    inp = safety_input(A.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk)
    digest = hashlib.sha256(inp).digest()
    n = int.from_bytes(digest, "big")
    expected_digits = str(n).zfill(78)[:30]
    expected = " ".join(expected_digits[i:i + 5] for i in range(0, 30, 5))
    assert safety_number(A.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk) == expected


def test_zfill_padding_for_small_digest():
    """§13 item 6: padding fixes the length at 78, so the result is deterministic for small n."""
    assert digest_to_safety_digits(b"\x00" * 32) == "00000 00000 00000 00000 00000 00000"
    one = digest_to_safety_digits((1).to_bytes(32, "big"))
    assert one == "00000 00000 00000 00000 00000 00000"  # 78-digit 0...01 → the first 30 are zeros
    # the maximum 256-bit number takes all 78 positions, the leading digits are non-zero
    top = digest_to_safety_digits(b"\xff" * 32)
    assert not top.startswith("0")


def test_swapped_key_roles_change_number():
    """A block is built as ed25519||x25519 (signing key first); swapping inside a block changes the code."""
    base = safety_number(A.sign_pk, A.dh_pk, B.sign_pk, B.dh_pk)
    swapped = safety_number(A.dh_pk, A.sign_pk, B.sign_pk, B.dh_pk)
    assert base != swapped


def test_wrong_key_length_rejected():
    with pytest.raises(ValueError):
        safety_number(A.sign_pk[:31], A.dh_pk, B.sign_pk, B.dh_pk)
