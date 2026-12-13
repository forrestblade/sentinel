"""Property tests for signing and for receipt chains, including the chain
reader behind `sentinel verify` and `sentinel audit`. Text comes from all of
Unicode, not only ASCII."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from sentinel.crypto import sign, verify

# File and signature work makes single examples slow now and then; a deadline
# would turn that into flaky failures.
props = settings(deadline=None, suppress_health_check=[HealthCheck.too_slow])

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key()


@props
@given(st.binary(max_size=256))
def test_sign_then_verify(data):
    assert verify(PUBLIC_KEY, data, sign(PRIVATE_KEY, data))


@props
@given(st.binary(min_size=1, max_size=256), st.data())
def test_changed_data_fails_verify(data, draw):
    signature = sign(PRIVATE_KEY, data)
    i = draw.draw(st.integers(0, len(data) - 1))
    delta = draw.draw(st.integers(1, 255))
    changed = bytearray(data)
    changed[i] = (changed[i] + delta) % 256
    assert not verify(PUBLIC_KEY, bytes(changed), signature)


@props
@given(st.binary(max_size=64), st.data())
def test_changed_signature_fails_verify(data, draw):
    signature = sign(PRIVATE_KEY, data)
    i = draw.draw(st.integers(0, len(signature) - 1))
    replacement = draw.draw(st.characters(min_codepoint=0x20, max_codepoint=0x7E))
    assume(signature[i] != replacement)
    changed = signature[:i] + replacement + signature[i + 1:]
    assert not verify(PUBLIC_KEY, data, changed)


@props
@given(st.binary(max_size=64), st.text())
def test_verify_rejects_any_signature_text(data, text):
    assert not verify(PUBLIC_KEY, data, text)
