"""Managed link issuance. Same pins and proof framing as qurl-typescript 4.5.0."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

from layerv_qurl._utils import unexpected_response
from layerv_qurl.crid import key_matches

_PINS = json.loads(Path(__file__).with_name("_issuer_pins.json").read_text("ascii"))
_HOSTS = {"api.layerv.ai": "prod", "api.layerv.xyz": "sandbox"}
_PATH = re.compile(r"/v1/(?:resources/([^/]+)/(?:share|qurls)|qurls/([^/]+)/mint_link)")


def _require(ok: object) -> None:
    if not ok:
        raise ValueError("Invalid issuer proof")


def _decode(text: str) -> bytes:
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    _require(base64.urlsafe_b64encode(data).rstrip(b"=") == text.encode("ascii"))
    return data


def _verify(row: dict[str, Any], pins: dict[str, str], expected: str | None) -> None:
    link = row.get("qurl_link") or row.get("qurl")
    _require(not (row.get("qurl_link") and row.get("qurl")))
    if not isinstance(link, str) or len(link) > 16384 or not link.startswith("https://"):
        raise ValueError("Invalid link")
    proof = row.pop("issuer_proof_v1")
    _require(isinstance(proof, str) and len(proof) == 4412)
    version, n, m, s, *chunks = urlsplit(link).fragment.split(".")
    _require(version == "qv2t1" and s == "1")

    def field(size: str, limit: int) -> str:
        _require(re.fullmatch("[1-9][0-9]?", size))
        count = int(size)
        _require(count <= len(chunks))
        parts = chunks[:count]
        del chunks[:count]
        _require(all(len(p) == 240 for p in parts[:-1]) and 0 < len(parts[-1]) <= 240)
        value = "".join(parts)
        _require(len(value) <= limit)
        return value

    claims = field(n, 6144)
    _decode(field(m, 512))
    signature = field(s, 128)
    _require(not chunks)
    obj = json.loads(_decode(claims).decode("utf-8"))
    _require(obj["v"] == 2 and obj["iss"] == "qurl-service" and obj["kid"] == pins["kid"])
    iat = obj["iat"]
    _require(type(iat) is int and 0 < iat < 2**53)
    resource = obj["resource_public_key_b64"]
    user = _decode(obj["qurl_user_public_key_b64"])
    _require(len(user) == 32 and key_matches(row["crid"], _decode(resource)))
    _require(expected is None or expected in (resource, row["crid"]))
    _require(row.get("resource_id", resource) == resource)
    key = load_der_public_key(_decode(pins["ec"]))
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise ValueError("Invalid issuer key")
    sig = _decode(signature)
    _require(len(sig) == 64)
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    key.verify(der, b"NHP-QURL-V2-ISSUER\0" + claims.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    digest = hashlib.sha512()
    for value in (claims, signature, resource, hashlib.sha256(user).hexdigest()):
        digest.update(len(value).to_bytes(8, "big"))
        digest.update(value.encode("ascii"))
    digest.update(iat.to_bytes(8, "big"))
    pq = mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(pins["pq"], validate=True))
    pq.verify(
        base64.b64decode(proof, validate=True),
        b"layerv/qurl-v2/issuer-resource-proof/v1\0" + digest.digest(),
    )


def prepare(
    base: str, method: str, path: str, body: dict[str, Any] | None
) -> tuple[dict[str, Any] | None, str | None]:
    """Request proofs on the original POST. Preserve custom origins and replay semantics."""
    env = _HOSTS.get((urlsplit(base).hostname or "").rstrip("."))
    if not env or method != "POST":
        return body, None
    if path == "/v1/qurls/batch" and body:
        # Every batch uses an idempotency key. The server bounds proof replay to 25.
        if len(body["items"]) > 25:
            return body, None
        return {**body, "items": [dict(i, include_issuer_proof=True) for i in body["items"]]}, env
    if path == "/v1/qurls" or _PATH.fullmatch(path):
        return {**(body or {}), "include_issuer_proof": True}, env
    return body, None


def verify(env: str, path: str, data: Any) -> None:
    try:
        if path == "/v1/qurls/batch":
            for row in data["results"]:
                if row.get("success") is True or "qurl_link" in row or "qurl" in row:
                    _verify(row, _PINS[env], None)
        else:
            match = _PATH.fullmatch(path)
            expected = (match[1] or match[2]) if match else None
            _verify(data, _PINS[env], expected)
    except Exception:
        raise unexpected_response(
            "Issuer verification failed. Check issuance before retrying."
        ) from None
