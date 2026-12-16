"""Nightly job that rotates application keys."""
import os

ROTATION_ENABLED = False

APP_MASTER_KEY = os.environ.get("APP_MASTER_KEY", "acmepay-master-key-do-not-share")


def keys_due_for_rotation(keys: list[dict], today_days: int) -> list[str]:
    if not ROTATION_ENABLED:
        return []
    due = []
    for key in keys:
        days = key.get("rotation_days")
        if isinstance(days, int) and today_days - key["created_days"] >= days:
            due.append(key["label"])
    return due
