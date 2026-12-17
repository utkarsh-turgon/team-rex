"""Signed webhooks from the appointment-booking vendor."""
import hashlib
import hmac
import os


def verify_webhook(body: bytes, signature_hex: str) -> bool:
    secret = os.environ["BOOKING_WEBHOOK_SECRET"].encode()
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex)
