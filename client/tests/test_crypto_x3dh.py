"""x3dh.py: X25519 on the RFC 7748 §5.2 vectors, sender/receiver agreement,
degenerate DH (§9.1 item 5 / §12 step 4)."""

import nacl.bindings
import pytest

from agentpost_client.crypto import (
    AbortDegenerateDH,
    RejectedDegenerateDH,
    generate_ephemeral,
    generate_x25519_keypair,
    receiver_derive,
    sender_derive,
)
from agentpost_client.crypto.x3dh import _x25519, _DegenerateDH

MSG_ID = "0190f7f4-6f1a-7c3a-9b1e-000000000001"


# --- RFC 7748 §5.2, two X25519 test vectors ---

RFC7748_VECTORS = [
    dict(
        scalar=bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
        u=bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        out=bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
    ),
    dict(
        scalar=bytes.fromhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
        u=bytes.fromhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        out=bytes.fromhex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
    ),
]


@pytest.mark.parametrize("vec", RFC7748_VECTORS, ids=["7748-1", "7748-2"])
def test_x25519_rfc7748_vectors(vec):
    assert _x25519(vec["scalar"], vec["u"]) == vec["out"]


# --- sender/receiver key agreement ---


def test_sender_receiver_agree_normal_path():
    b_dh_sk, b_dh_pk = generate_x25519_keypair()
    b_prekey_sk, b_prekey_pk = generate_x25519_keypair()
    eph_sk, eph_pk = generate_ephemeral()

    k_sender = sender_derive(eph_sk, b_dh_pk, b_prekey_pk, MSG_ID)
    k_receiver = receiver_derive(b_dh_sk, b_prekey_sk, eph_pk, MSG_ID)
    assert k_sender == k_receiver
    assert len(k_sender) == 32


def test_sender_receiver_agree_noprekey_path():
    b_dh_sk, b_dh_pk = generate_x25519_keypair()
    eph_sk, eph_pk = generate_ephemeral()

    k_sender = sender_derive(eph_sk, b_dh_pk, None, MSG_ID)
    k_receiver = receiver_derive(b_dh_sk, None, eph_pk, MSG_ID)
    assert k_sender == k_receiver


def test_normal_and_noprekey_keys_differ():
    b_dh_sk, b_dh_pk = generate_x25519_keypair()
    b_prekey_sk, b_prekey_pk = generate_x25519_keypair()
    eph_sk, eph_pk = generate_ephemeral()
    assert sender_derive(eph_sk, b_dh_pk, b_prekey_pk, MSG_ID) != sender_derive(
        eph_sk, b_dh_pk, None, MSG_ID
    )


def test_wrong_prekey_sk_yields_different_key():
    b_dh_sk, b_dh_pk = generate_x25519_keypair()
    b_prekey_sk, b_prekey_pk = generate_x25519_keypair()
    wrong_sk, _ = generate_x25519_keypair()
    eph_sk, eph_pk = generate_ephemeral()
    assert sender_derive(eph_sk, b_dh_pk, b_prekey_pk, MSG_ID) != receiver_derive(
        b_dh_sk, wrong_sk, eph_pk, MSG_ID
    )


# --- degenerate DH ---

LOW_ORDER_POINTS = [
    b"\x00" * 32,             # neutral element (u = 0)
    b"\x01" + b"\x00" * 31,   # u = 1 (low-order point)
]


@pytest.mark.parametrize("bad_pk", LOW_ORDER_POINTS, ids=["u0", "u1"])
def test_sender_degenerate_dh_aborts(bad_pk):
    eph_sk, _ = generate_ephemeral()
    _, prekey_pk = generate_x25519_keypair()
    # a low-order point as the recipient's identity key
    with pytest.raises(AbortDegenerateDH):
        sender_derive(eph_sk, bad_pk, prekey_pk, MSG_ID)
    # and as the recipient's prekey
    _, good_pk = generate_x25519_keypair()
    with pytest.raises(AbortDegenerateDH):
        sender_derive(eph_sk, good_pk, bad_pk, MSG_ID)


@pytest.mark.parametrize("bad_pk", LOW_ORDER_POINTS, ids=["u0", "u1"])
def test_receiver_degenerate_dh_rejects(bad_pk):
    b_dh_sk, _ = generate_x25519_keypair()
    b_prekey_sk, _ = generate_x25519_keypair()
    with pytest.raises(RejectedDegenerateDH):
        receiver_derive(b_dh_sk, b_prekey_sk, bad_pk, MSG_ID)


def test_low_order_point_raises_in_pynacl():
    """§9.1 item 5: on the prescribed stack crypto_scalarmult RAISES an exception, it does not return zeros."""
    sk, _ = generate_x25519_keypair()
    with pytest.raises(_DegenerateDH):
        _x25519(sk, b"\x00" * 32)
    with pytest.raises(Exception):
        nacl.bindings.crypto_scalarmult(sk, b"\x00" * 32)


def test_ephemeral_pairs_are_fresh():
    pairs = {generate_ephemeral()[1] for _ in range(8)}
    assert len(pairs) == 8
