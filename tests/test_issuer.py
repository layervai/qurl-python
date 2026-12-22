"""Exercise the managed POST boundary without using deployment private keys."""

import base64
import hashlib
import json
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from layerv_qurl import AsyncQURLClient, QURLClient, _issuer
from layerv_qurl.errors import ValidationError


def enc(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def test_both_signatures_and_binding(monkeypatch):

    ec_key = ec.generate_private_key(ec.SECP256R1())
    pq_key = mldsa.MLDSA65PrivateKey.generate()
    resource = ec_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    user = bytes(range(32))
    payload = b"\x01" + hashlib.sha256(b"NHP-QURL-CRID-V1\0" + resource).digest()
    crc = 0xFFFFFFFF
    for b in payload:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    rid = (
        base64.b32encode(payload + (crc ^ 0xFFFFFFFF).to_bytes(4, "big"))
        .decode()
        .lower()
        .rstrip("=")
    )
    claims = enc(
        json.dumps(
            dict(
                v=2,
                kid="test",
                iss="qurl-service",
                iat=42,
                resource_public_key_b64=enc(resource),
                qurl_user_public_key_b64=enc(user),
            )
        ).encode()
    )
    sig = ec_key.sign(b"NHP-QURL-V2-ISSUER\0" + claims.encode(), ec.ECDSA(hashes.SHA256()))
    signature = enc(b"".join(n.to_bytes(32, "big") for n in decode_dss_signature(sig)))
    frame = b"".join(
        len(x).to_bytes(8, "big") + x.encode()
        for x in (claims, signature, enc(resource), hashlib.sha256(user).hexdigest())
    )
    proof = pq_key.sign(
        b"layerv/qurl-v2/issuer-resource-proof/v1\0"
        + hashlib.sha512(frame + (42).to_bytes(8, "big")).digest()
    )
    pins = dict(
        kid="test",
        ec=enc(resource),
        pq=base64.b64encode(pq_key.public_key().public_bytes_raw()).decode(),
    )
    monkeypatch.setitem(_issuer._PINS, "test", pins)
    row = dict(
        crid=rid,
        issuer_proof_v1=base64.b64encode(proof).decode(),
        qurl_link=f"https://example.org/#qv2t1.2.1.1.{claims[:240]}.{claims[240:]}.YQ.{signature}",
    )
    path = f"/v1/resources/{rid}/qurls"
    _issuer.verify("test", path, row.copy())
    batch = dict(results=[dict(row, success=True), dict(success=False)])
    _issuer.verify("test", "/v1/qurls/batch", batch)
    assert "issuer_proof_v1" not in batch["results"][0]
    for item in (
        dict(row, issuer_proof_v1="A" * 4412),
        dict(row, crid="wrong"),
        dict(row, qurl_link=""),
    ):
        with pytest.raises(ValidationError):
            _issuer.verify("test", path, item)
    with pytest.raises(ValidationError):
        _issuer.verify("test", "/v1/resources/wrong/qurls", row.copy())
    pins["ec"] = _issuer._PINS["prod"]["ec"]
    with pytest.raises(ValidationError):
        _issuer.verify("test", path, row.copy())


async def test_missing_proof_no_retry():
    calls = []

    def respond(request):
        calls.append(json.loads(request.content))
        return httpx.Response(201, json={"data": {"qurl_link": "sensitive"}})

    transport = httpx.MockTransport(respond)
    with httpx.Client(transport=transport) as http, pytest.raises(ValidationError) as error:
        QURLClient(api_key="test", http_client=http).create("https://example.com", name="test")
    assert "sensitive" not in str(error.value)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(ValidationError):
            await AsyncQURLClient(api_key="test", http_client=client).create(
                "https://example.com", name="test"
            )
    assert len(calls) == 2 and all(item["include_issuer_proof"] for item in calls)


@pytest.mark.parametrize("count", [25, 26, 100])
def test_managed_batches_and_custom_hosts(count):
    body: dict[str, Any] = {"items": [{}] * count}
    prepared, env = _issuer.prepare("https://api.layerv.ai", "POST", "/v1/qurls/batch", body)
    assert env == "prod"
    assert prepared == {"items": [{"include_issuer_proof": True}] * count}
    assert body == {"items": [{}] * count}
    assert _issuer.prepare("https://local.test", "POST", "/v1/qurls/batch", body) == (body, None)
    assert _issuer.prepare("https://api.layerv.ai.example", "POST", "/v1/qurls", {}) == ({}, None)
