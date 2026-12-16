"""Checksums for uploaded documents, caching and the audit trail.

FIX-018: KYC upload checksums use SHA-256 with an algorithm prefix
("sha256:<hex>") so the scheme can change again without ambiguity. Legacy bare
MD5 checksums are NOT trusted for integrity by default; set
ACMEPAY_ACCEPT_LEGACY_MD5_CHECKSUMS=1 only during the one-off recompute window,
and use upgrade_checksum() to replace them.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re

_LEGACY_MD5 = re.compile(r"[0-9a-f]{32}")


def upload_checksum(data: bytes) -> str:
    """Stored with each uploaded KYC document; checked before the document is used."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def is_upload_intact(data: bytes, stored_checksum: str) -> bool:
    if stored_checksum.startswith("sha256:"):
        return hmac.compare_digest(upload_checksum(data), stored_checksum)
    if _LEGACY_MD5.fullmatch(stored_checksum) and os.environ.get("ACMEPAY_ACCEPT_LEGACY_MD5_CHECKSUMS") == "1":
        return hmac.compare_digest(hashlib.md5(data).hexdigest(), stored_checksum)
    return False


def upgrade_checksum(data: bytes, stored_checksum: str) -> str | None:
    """Migration helper: returns a SHA-256 checksum if the stored legacy checksum matches."""
    if is_upload_intact(data, stored_checksum) or (
            _LEGACY_MD5.fullmatch(stored_checksum)
            and hmac.compare_digest(hashlib.md5(data).hexdigest(), stored_checksum)):
        return upload_checksum(data)
    return None


def cache_key(customer_id: int, report_name: str) -> str:
    """Key for the in-memory report cache."""
    return hashlib.sha256(f"{customer_id}:{report_name}".encode()).hexdigest()


def audit_digest(record: bytes) -> str:
    """Digest written to the append-only audit log."""
    return hashlib.sha256(record).hexdigest()
