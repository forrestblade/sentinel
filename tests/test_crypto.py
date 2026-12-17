"""Tests for Ed25519 crypto operations."""

import os

import pytest

from sentinel.crypto import (
    generate_keypair,
    load_private_key,
    load_public_key,
    sha256_hex,
    sign,
    verify,
)


def test_generate_keypair_creates_files(tmp_path):
    key_dir = tmp_path / "keys"
    generate_keypair(key_dir)
    assert (key_dir / "sentinel.key").exists()
    assert (key_dir / "sentinel.pub").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes are not represented faithfully on Windows")
def test_private_key_permissions(tmp_path):
    key_dir = tmp_path / "keys"
    generate_keypair(key_dir)
    mode = os.stat(key_dir / "sentinel.key").st_mode & 0o777
    assert mode == 0o600


def test_roundtrip_sign_verify(key_pair):
    priv, pub, _ = key_pair
    data = b"hello sentinel"
    sig = sign(priv, data)
    assert verify(pub, data, sig)


def test_bad_signature_rejected(key_pair):
    priv, pub, _ = key_pair
    data = b"hello sentinel"
    sig = sign(priv, data)
    assert not verify(pub, b"tampered data", sig)


def test_wrong_key_rejected(tmp_path):
    key_dir1 = tmp_path / "keys1"
    key_dir2 = tmp_path / "keys2"
    priv1, _ = generate_keypair(key_dir1)
    _, pub2 = generate_keypair(key_dir2)
    sig = sign(priv1, b"data")
    assert not verify(pub2, b"data", sig)


def test_key_persistence(key_pair):
    _, _, key_dir = key_pair
    priv = load_private_key(key_dir / "sentinel.key")
    pub = load_public_key(key_dir / "sentinel.pub")
    data = b"persistence test"
    sig = sign(priv, data)
    assert verify(pub, data, sig)


def test_sha256_hex():
    result = sha256_hex(b"hello")
    assert len(result) == 64
    assert result == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_sha256_deterministic():
    assert sha256_hex(b"test") == sha256_hex(b"test")


def test_sha256_different_inputs():
    assert sha256_hex(b"a") != sha256_hex(b"b")


def _with_char(text: str, i: int, char: str) -> str:
    return text[:i] + char + text[i + 1:]


def test_verify_rejects_signature_text_that_only_decodes_alike():
    """A 64-byte signature is 86 base64 characters and '=='. The last
    character carries 2 bits; the other 4 must be zero. Lax decoding ignored
    them, and also skipped characters outside the alphabet, so other texts
    passed as the same signature."""
    priv, pub, _ = _keys()
    data = b"receipt"
    signature = sign(priv, data)
    last = signature[85]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    same_top_bits = alphabet[alphabet.index(last) | 0b1111]
    assert same_top_bits != last
    for changed in (
        _with_char(signature, 85, same_top_bits),  # nonzero padding bits
        signature[:10] + "!" + signature[10:],     # a character outside the alphabet
        signature + "\n",                          # trailing whitespace
        signature.rstrip("="),                     # padding dropped
    ):
        assert not verify(pub, data, changed), changed
    assert verify(pub, data, signature)


def _keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv = Ed25519PrivateKey.from_private_bytes(bytes(32))
    return priv, priv.public_key(), None
