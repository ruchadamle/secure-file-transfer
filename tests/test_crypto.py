from client.gui_client import format_expiry_for_local_user
from client.secure_transfer import (
    decrypt_bytes,
    derive_shared_key,
    encode_public_key,
    encrypt_bytes,
    generate_aes_key,
    decode_public_key,
    generate_private_key,
    public_bytes,
)


def test_encrypt_then_decrypt_round_trip():
    key = generate_aes_key()
    plaintext = b"top secret file contents"

    payload = encrypt_bytes(plaintext, key)

    assert payload != plaintext
    assert decrypt_bytes(payload, key) == plaintext


def test_dh_derived_keys_match():
    alice_private = generate_private_key()
    bob_private = generate_private_key()

    alice_shared = derive_shared_key(alice_private, public_bytes(bob_private))
    bob_shared = derive_shared_key(bob_private, public_bytes(alice_private))

    assert alice_shared == bob_shared
    assert len(alice_shared) == 32


def test_public_key_round_trip():
    private_key = generate_private_key()
    encoded = encode_public_key(public_bytes(private_key))

    assert decode_public_key(encoded) == public_bytes(private_key)


def test_dh_derived_key_can_encrypt_and_decrypt():
    sender_private = generate_private_key()
    receiver_private = generate_private_key()

    sender_key = derive_shared_key(sender_private, public_bytes(receiver_private))
    receiver_key = derive_shared_key(receiver_private, public_bytes(sender_private))
    payload = encrypt_bytes(b"class proposal flow", sender_key)

    assert decrypt_bytes(payload, receiver_key) == b"class proposal flow"


def test_expiry_format_is_human_readable():
    formatted = format_expiry_for_local_user("2026-05-11T20:23:00+00:00")
    assert formatted.count("-") == 2
    assert ":" in formatted
    assert formatted.endswith(("AM", "PM"))
