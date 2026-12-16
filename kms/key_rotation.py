"""Nightly job that rotates application keys.

FIX-010:
* Rotation is ON by default (ACMEPAY_KEY_ROTATION_ENABLED=0 is an explicit,
  logged opt-out for emergencies only).
* Keys with no rotation period ("never"/missing) are reported as overdue so they
  are alerted on instead of silently skipped.
* APP_MASTER_KEY has no in-source fallback: get_app_master_key() fails closed
  when the secret manager/KMS has not populated it.
"""
from __future__ import annotations

import logging
import os

from app.security.secrets import MissingSecretError, load_symmetric_key

log = logging.getLogger(__name__)

ROTATION_ENABLED = os.environ.get("ACMEPAY_KEY_ROTATION_ENABLED", "1") != "0"


def get_app_master_key() -> bytes:
    """256-bit master key from APP_MASTER_KEY (hex/base64). No default - fail closed."""
    return load_symmetric_key("APP_MASTER_KEY", 32)


def keys_due_for_rotation(keys: list[dict], today_days: int) -> list[str]:
    if not ROTATION_ENABLED:
        log.warning("key rotation disabled via ACMEPAY_KEY_ROTATION_ENABLED=0")
        return []
    due = []
    for key in keys:
        days = key.get("rotation_days")
        if not isinstance(days, int) or days <= 0:
            log.warning("key %s has no rotation period (%r); treating as overdue", key.get("label"), days)
            due.append(key["label"])
        elif today_days - key["created_days"] >= days:
            due.append(key["label"])
    return due


__all__ = ["MissingSecretError", "ROTATION_ENABLED", "get_app_master_key", "keys_due_for_rotation"]
