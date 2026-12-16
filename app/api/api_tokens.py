"""API tokens handed to merchants. Stored in users.api_token."""
import uuid


def new_api_token() -> str:
    return uuid.uuid4().hex
