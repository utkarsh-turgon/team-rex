"""Checksums for uploaded documents, caching and the audit trail."""
import hashlib


def upload_checksum(data: bytes) -> str:
    """Stored with each uploaded KYC document; checked before the document is used."""
    return hashlib.md5(data).hexdigest()


def is_upload_intact(data: bytes, stored_checksum: str) -> bool:
    return upload_checksum(data) == stored_checksum


def cache_key(customer_id: int, report_name: str) -> str:
    """Key for the in-memory report cache."""
    return hashlib.md5(f"{customer_id}:{report_name}".encode()).hexdigest()


def audit_digest(record: bytes) -> str:
    """Digest written to the append-only audit log."""
    return hashlib.sha256(record).hexdigest()
