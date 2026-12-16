"""Backend side of the T200 transaction-record format (FIX-007, preparatory).

Today (v1, deployed firmware): AES-128-ECB under ONE fleet-wide key burned into
all 48,000 terminals + CRC32 "integrity" tag. Neither confidentiality nor
integrity holds once the key is extracted from any single device.

Target (v2, needs new terminal firmware / hardware - see
docs/runbooks/t200-record-crypto.md):
  * per-device 128-bit key derived at manufacture from a base derivation key that
    never leaves the HSM: K_dev = HKDF-SHA256(BDK, info="acmepay-t200-record-v2"|device_id)
    (AES-128 keeps tiny-crypto's AES core usable on the Cortex-M4; 38 KB flash budget)
  * AES-CCM (authenticated) with an 8-byte tag; 13-byte nonce = device_id(8) | counter(4) | 0x02
  * record = 0x02 | device_id(8) | counter(4) | ciphertext | tag(8); header is AAD
  * backend rejects replays (counter must increase) and unknown versions.
This module lets the backend accept v2 records the day the first upgraded device
ships, while v1 records continue to be handled by the existing (legacy) pipeline.
"""
from __future__ import annotations

import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RECORD_V2 = 0x02
_HDR = struct.Struct(">B8sI")  # version, device_id, counter
_TAG_LEN = 8


def derive_device_key(base_derivation_key: bytes, device_id: bytes) -> bytes:
    if len(base_derivation_key) < 32 or len(device_id) != 8:
        raise ValueError("BDK must be >= 32 bytes and device_id exactly 8 bytes")
    return HKDF(algorithm=hashes.SHA256(), length=16, salt=None,
                info=b"acmepay-t200-record-v2|" + device_id).derive(base_derivation_key)


def _nonce(device_id: bytes, counter: int) -> bytes:
    return device_id + struct.pack(">I", counter) + bytes([RECORD_V2])


def seal_record_v2(device_key: bytes, device_id: bytes, counter: int, record: bytes) -> bytes:
    """Reference implementation of what v2 firmware must emit (used for tests/vectors)."""
    header = _HDR.pack(RECORD_V2, device_id, counter)
    return header + AESCCM(device_key, tag_length=_TAG_LEN).encrypt(_nonce(device_id, counter), record, header)


def open_record_v2(base_derivation_key: bytes, blob: bytes, last_counter: int) -> tuple[bytes, int]:
    """Returns (record, counter). Raises ValueError on bad version/replay, InvalidTag on tamper."""
    if len(blob) < _HDR.size + _TAG_LEN or blob[0] != RECORD_V2:
        raise ValueError("not a v2 record (v1 records go through the legacy pipeline)")
    version, device_id, counter = _HDR.unpack(blob[:_HDR.size])
    if counter <= last_counter:
        raise ValueError("replayed or out-of-order record")
    key = derive_device_key(base_derivation_key, device_id)
    record = AESCCM(key, tag_length=_TAG_LEN).decrypt(_nonce(device_id, counter), blob[_HDR.size:], blob[:_HDR.size])
    return record, counter
