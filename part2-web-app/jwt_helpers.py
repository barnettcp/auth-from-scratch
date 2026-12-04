"""Small JWT helpers for the illustrative Flask servers."""

from __future__ import annotations

import base64
import json
import time
from typing import Iterable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padding_needed = 4 - (len(value) % 4)
    if padding_needed != 4:
        value += "=" * padding_needed
    return base64.urlsafe_b64decode(value)


def sign_jwt(private_key: rsa.RSAPrivateKey, issuer: str, payload: dict, kid: str) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    header_segment = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_segment = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_segment}.{payload_segment}".encode()
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_segment}.{payload_segment}.{b64url_encode(signature)}"


def verify_jwt(
    token: str,
    public_key,
    *,
    issuer: str,
    audiences: Iterable[str] | None = None,
    subject: str | None = None,
    key_id: str | None = None,
) -> dict:
    try:
        header_segment, payload_segment, signature_segment = token.split(".")
    except ValueError as exc:
        raise ValueError("Token must have three segments") from exc

    header = json.loads(b64url_decode(header_segment))
    if header.get("alg") != "RS256":
        raise ValueError(f"Unexpected algorithm: {header.get('alg')!r}")
    if key_id is not None and header.get("kid") != key_id:
        raise ValueError("Token key ID does not match")

    signing_input = f"{header_segment}.{payload_segment}".encode()
    public_key.verify(
        b64url_decode(signature_segment),
        signing_input,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )

    payload = json.loads(b64url_decode(payload_segment))

    if payload.get("iss") != issuer:
        raise ValueError(f"Untrusted issuer: {payload.get('iss')!r}")
    if payload.get("exp", 0) < time.time():
        raise ValueError("Token has expired")
    if payload.get("iat", 0) > time.time():
        raise ValueError("Token issued in the future")
    if subject is not None and payload.get("sub") != subject:
        raise ValueError("Token subject does not match")

    if audiences is not None:
        audience_claim = payload.get("aud")
        if isinstance(audience_claim, str):
            token_audiences = {audience_claim}
        elif isinstance(audience_claim, list):
            token_audiences = set(audience_claim)
        else:
            token_audiences = set()
        if not set(audiences).intersection(token_audiences):
            raise ValueError("Token audience does not match")

    return payload


def public_key_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def rsa_public_jwk(public_key, *, key_id: str, use: str = "sig") -> dict:
    numbers = public_key.public_numbers()
    return {
        "kty": "RSA",
        "kid": key_id,
        "use": use,
        "alg": "RS256",
        "n": b64url_encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64url_encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }
