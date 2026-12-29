"""Shared request signature format for the API and its clients."""

import hashlib
import hmac
import json
import secrets
import time

WINDOW_SECONDS = 300


def sign_request(
    api_key: str,
    key_id: str,
    method: str,
    raw_path: bytes,
    query: bytes,
    body: bytes,
    content_type: str,
    timestamp: str,
    nonce: str,
) -> str:
    payload = json.dumps(
        [
            "scores-v1",
            key_id,
            method.upper(),
            raw_path.hex(),
            query.hex(),
            content_type,
            hashlib.sha256(body).hexdigest(),
            timestamp,
            nonce,
        ],
        separators=(",", ":"),
    ).encode("ascii")
    return hmac.new(bytes.fromhex(api_key), payload, hashlib.md5).hexdigest()


def signed_headers(
    api_key: str,
    key_id: str,
    method: str,
    raw_path: bytes,
    query: bytes = b"",
    body: bytes = b"",
    content_type: str = "",
) -> dict[str, str]:
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    token = sign_request(
        api_key, key_id, method, raw_path, query, body, content_type, timestamp, nonce
    )
    return {
        "X-Key-Id": key_id,
        "X-Timestamp": timestamp,
        "X-Nonce": nonce,
        "Token": token,
    }
