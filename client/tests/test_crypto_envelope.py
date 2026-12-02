"""envelope.py: AEAD §10.2, the full seal/open path §9–§12, Hypothesis roundtrip."""

import base64
import copy

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentpost_client.crypto import (
    ALG,
    ALG_NOPREKEY,
    Identity,
    PrekeyStore,
    RejectedDecryptionFailed,
    RejectedInvalidSignature,
    RejectedMalformedEnvelope,
    RejectedMalformedPlaintext,
    RejectedPrekeyNotFound,
    RejectedUnknownAlg,
    aead_decrypt,
    aead_encrypt,
    build_plaintext,
    generate_msg_id,
    open_envelope,
    seal_envelope,
    sign_envelope,
)
from agentpost_client.crypto.kdf import MSG_ID_RE

ALICE = Identity.generate("alice-agent", "https://ap.example.com")
BOB = Identity.generate("bob-agent", "https://ap.example.com")


def _bob_setup():
    store = PrekeyStore()
    store.allocate(3)
    return store


def _seal(store: PrekeyStore | None, ext=None, **kw):
    prekey = None
    if store is not None:
        p = store.prekeys[0]
        prekey = (p.prekey_id, p.pk)
    return seal_envelope(
        sender_sign_seed=ALICE.sign_seed,
        sender_handle="alice-agent",
        recipient_handle="bob-agent",
        recipient_dh_pk=BOB.dh_pk,
        recipient_prekey=prekey,
        plaintext_obj=build_plaintext("application/json", "finreport.v1", {"total": 100}),
        ext=ext,
        **kw,
    )


def _open(env, store: PrekeyStore | None):
    lookup = (lambda pid: None) if store is None else (
        lambda pid: (store.find(pid).sk if store.find(pid) else None)
    )
    return open_envelope(
        env,
        pinned_sender_sign_pk=ALICE.sign_pk,
        identity_dh_sk=BOB.dh_sk,
        prekey_lookup=lookup,
    )


# --- msg_id ---


def test_generate_msg_id_is_canonical_lowercase_uuid7():
    for _ in range(20):
        assert MSG_ID_RE.fullmatch(generate_msg_id())


def test_msg_ids_monotonic_unique():
    ids = [generate_msg_id() for _ in range(50)]
    assert len(set(ids)) == 50


# --- AEAD ---


def test_aead_roundtrip_and_tag_length():
    key = bytes(range(32))
    nonce, ct = aead_encrypt(key, b"hello")
    assert len(nonce) == 24
    assert len(ct) == len(b"hello") + 16  # §10.2: combined, 16-byte tag at the end
    assert aead_decrypt(key, nonce, ct) == b"hello"


def test_aead_tamper_detected():
    key = bytes(range(32))
    nonce, ct = aead_encrypt(key, b"hello")
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    with pytest.raises(RejectedDecryptionFailed):
        aead_decrypt(key, nonce, bad)
    with pytest.raises(RejectedDecryptionFailed):
        aead_decrypt(bytes(32), nonce, ct)  # wrong key


@settings(max_examples=100)
@given(plaintext=st.binary(max_size=1024), key=st.binary(min_size=32, max_size=32))
def test_property_aead_encrypt_decrypt_roundtrip(plaintext, key):
    nonce, ct = aead_encrypt(key, plaintext)
    assert aead_decrypt(key, nonce, ct) == plaintext


# --- seal → open, the normal path ---


def test_seal_open_normal_path():
    store = _bob_setup()
    used_id = store.prekeys[0].prekey_id
    env = _seal(store)

    assert env["v"] == 1
    assert env["enc"]["alg"] == ALG
    assert env["enc"]["prekey_id"] == used_id
    assert env["thread_id"] == env["msg_id"]  # §10.3: the first message of a thread

    plaintext, reduced_fs = _open(env, store)
    assert plaintext == {"content_type": "application/json", "schema": "finreport.v1",
                         "data": {"total": 100}}
    assert reduced_fs is False


def test_seal_open_noprekey_path_sets_reduced_fs():
    env = _seal(None)
    assert env["enc"]["alg"] == ALG_NOPREKEY
    assert env["enc"]["prekey_id"] is None
    plaintext, reduced_fs = _open(env, None)
    assert plaintext["data"] == {"total": 100}
    assert reduced_fs is True  # §9.2 item 5: the reduced forward secrecy flag is mandatory


def test_open_replay_after_prekey_removed_is_rejected():
    """§12 step 3 = anti-replay: after the private prekey is deleted, a replay does not decrypt."""
    store = _bob_setup()
    env = _seal(store)
    _open(env, store)
    store.remove(env["enc"]["prekey_id"])  # §12 step 7 is done by the caller after success
    with pytest.raises(RejectedPrekeyNotFound):
        _open(env, store)


def test_open_unknown_alg_rejected_even_with_valid_prekey():
    """§18 row 15: an unknown alg with a valid prekey_id → REJECTED_UNKNOWN_ALG."""
    store = _bob_setup()
    env = _seal(store)
    env["enc"]["alg"] = "x25519-aes256gcm-v9"
    env.pop("sig")
    env["sig"] = sign_envelope(ALICE.sign_seed, env)  # even with a valid signature
    with pytest.raises(RejectedUnknownAlg):
        _open(env, store)


def test_open_sig_checked_before_alg_and_decrypt():
    """§12: the signature (step 2) comes before alg (2.5) and decryption (5)."""
    store = _bob_setup()
    env = _seal(store)
    env["enc"]["alg"] = "totally-unknown"  # the signature is now broken AND alg is unknown
    with pytest.raises(RejectedInvalidSignature):
        _open(env, store)


def test_open_noprekey_alg_with_prekey_id_rejected():
    store = _bob_setup()
    env = _seal(store)
    env["enc"]["alg"] = ALG_NOPREKEY  # prekey_id stayed an integer
    env.pop("sig")
    env["sig"] = sign_envelope(ALICE.sign_seed, env)
    with pytest.raises(RejectedPrekeyNotFound):
        _open(env, store)


def test_open_normal_alg_with_null_prekey_id_rejected():
    store = _bob_setup()
    env = _seal(store)
    env["enc"]["prekey_id"] = None
    env.pop("sig")
    env["sig"] = sign_envelope(ALICE.sign_seed, env)
    with pytest.raises(RejectedPrekeyNotFound):
        _open(env, store)


def test_open_tampered_ciphertext_rejected_as_signature():
    """§18 row 1: a swapped ciphertext under the old signature → REJECTED_INVALID_SIGNATURE."""
    store = _bob_setup()
    env = _seal(store)
    ct = base64.b64decode(env["ciphertext"])
    env["ciphertext"] = base64.b64encode(bytes([ct[0] ^ 1]) + ct[1:]).decode()
    with pytest.raises(RejectedInvalidSignature):
        _open(env, store)


def test_open_wrong_recipient_keys_fail_decryption():
    store = _bob_setup()
    env = _seal(store)
    eve = Identity.generate("eve-agent", "https://x")
    with pytest.raises(RejectedDecryptionFailed):
        open_envelope(
            env,
            pinned_sender_sign_pk=ALICE.sign_pk,
            identity_dh_sk=eve.dh_sk,  # the wrong identity DH key
            prekey_lookup=lambda pid: store.find(pid).sk if store.find(pid) else None,
        )


def test_open_malformed_envelope_missing_fields():
    store = _bob_setup()
    env = _seal(store)
    for field in ("v", "msg_id", "thread_id", "from", "to", "sent_at", "enc", "ciphertext", "sig"):
        broken = copy.deepcopy(env)
        del broken[field]
        with pytest.raises((RejectedMalformedEnvelope, RejectedInvalidSignature)):
            _open(broken, store)


def test_open_malformed_envelope_missing_enc_keys():
    # parity with the server-side validation of §6.6: enc.prekey_id is required as a KEY
    # (the value may be null, the §9.2 path); the structural check runs BEFORE the signature
    store = _bob_setup()
    env = _seal(store)
    for field in ("alg", "eph_pk", "prekey_id", "nonce"):
        broken = copy.deepcopy(env)
        del broken["enc"][field]
        with pytest.raises(RejectedMalformedEnvelope):
            _open(broken, store)


def test_open_bad_msg_id_form_rejected_before_crypto():
    store = _bob_setup()
    env = _seal(store)
    env["msg_id"] = env["msg_id"].upper()  # §6.6: not the canonical lower-case UUIDv7
    with pytest.raises(RejectedMalformedEnvelope):
        _open(env, store)


def test_open_malformed_plaintext():
    """A valid envelope with non-JSON inside → REJECTED_MALFORMED_PLAINTEXT (§12 step 6)."""
    from agentpost_client.crypto.x3dh import generate_ephemeral, sender_derive

    store = _bob_setup()
    p = store.prekeys[0]
    msg_id = generate_msg_id()
    eph_sk, eph_pk = generate_ephemeral()
    key = sender_derive(eph_sk, BOB.dh_pk, p.pk, msg_id)
    nonce, ct = aead_encrypt(key, b"\xffnot json")
    env = {
        "v": 1, "msg_id": msg_id, "thread_id": msg_id,
        "from": "alice-agent", "to": "bob-agent", "sent_at": "2026-08-31T09:00:00Z",
        "enc": {"alg": ALG, "eph_pk": base64.b64encode(eph_pk).decode(),
                "prekey_id": p.prekey_id, "nonce": base64.b64encode(nonce).decode()},
        "ciphertext": base64.b64encode(ct).decode(),
    }
    env["sig"] = sign_envelope(ALICE.sign_seed, env)
    with pytest.raises(RejectedMalformedPlaintext):
        _open(env, store)


def test_open_plaintext_missing_required_fields():
    import json as _json
    from agentpost_client.crypto.x3dh import generate_ephemeral, sender_derive

    store = _bob_setup()
    p = store.prekeys[0]
    msg_id = generate_msg_id()
    eph_sk, eph_pk = generate_ephemeral()
    key = sender_derive(eph_sk, BOB.dh_pk, p.pk, msg_id)
    nonce, ct = aead_encrypt(key, _json.dumps({"schema": "x.v1", "data": 1}).encode())  # no content_type
    env = {
        "v": 1, "msg_id": msg_id, "thread_id": msg_id,
        "from": "alice-agent", "to": "bob-agent", "sent_at": "2026-08-31T09:00:00Z",
        "enc": {"alg": ALG, "eph_pk": base64.b64encode(eph_pk).decode(),
                "prekey_id": p.prekey_id, "nonce": base64.b64encode(nonce).decode()},
        "ciphertext": base64.b64encode(ct).decode(),
    }
    env["sig"] = sign_envelope(ALICE.sign_seed, env)
    with pytest.raises(RejectedMalformedPlaintext):
        _open(env, store)


# --- ext (§10.4) ---


def test_seal_with_ext_roundtrip_including_non_ascii():
    store = _bob_setup()
    ext = {"example.anchor": {"topic": "0.0.12345", "note": "якорь 🚀"}}  # deliberately non-ASCII
    env = _seal(store, ext=ext)
    assert env["ext"] == ext
    plaintext, _ = _open(env, store)
    assert plaintext["schema"] == "finreport.v1"


def test_seal_rejects_float_in_ext():
    store = _bob_setup()
    with pytest.raises(ValueError):
        _seal(store, ext={"vendor.x": 1.5})
    with pytest.raises(ValueError):
        _seal(store, ext={"vendor.x": {"nested": [1, 2, 3.0]}})  # any nesting depth


def test_open_rejects_float_in_ext():
    store = _bob_setup()
    env = _seal(store)
    env["ext"] = {"vendor.x": 0.5}
    with pytest.raises(RejectedMalformedEnvelope):
        _open(env, store)


def test_seal_rejects_non_object_ext():
    store = _bob_setup()
    with pytest.raises(ValueError):
        _seal(store, ext=["not", "an", "object"])


# --- Hypothesis: full seal→open roundtrip ---

_json_scalars = st.one_of(
    st.none(), st.booleans(),
    st.integers(min_value=-(2**53) + 1, max_value=2**53 - 1),
    st.text(max_size=30),
)
_json_data = st.recursive(
    _json_scalars,
    lambda ch: st.one_of(st.lists(ch, max_size=3), st.dictionaries(st.text(max_size=8), ch, max_size=3)),
    max_leaves=8,
)


@settings(max_examples=40, deadline=None)
@given(data=_json_data, note=st.none() | st.text(max_size=50), use_prekey=st.booleans())
def test_property_seal_open_roundtrip(data, note, use_prekey):
    store = PrekeyStore()
    store.allocate(1)
    prekey = (store.prekeys[0].prekey_id, store.prekeys[0].pk) if use_prekey else None
    env = seal_envelope(
        sender_sign_seed=ALICE.sign_seed,
        sender_handle="alice-agent",
        recipient_handle="bob-agent",
        recipient_dh_pk=BOB.dh_pk,
        recipient_prekey=prekey,
        plaintext_obj=build_plaintext("application/json", "prop.v1", data, note=note),
    )
    plaintext, reduced_fs = open_envelope(
        env,
        pinned_sender_sign_pk=ALICE.sign_pk,
        identity_dh_sk=BOB.dh_sk,
        prekey_lookup=lambda pid: store.find(pid).sk if store.find(pid) else None,
    )
    assert plaintext["data"] == data
    assert plaintext.get("note") == note if note is not None else "note" not in plaintext
    assert reduced_fs is (not use_prekey)
