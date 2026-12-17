"""On-disk cache for rendered PDF letters."""
import hashlib
import os

CACHE_DIR = os.environ.get("LARKSPUR_CACHE", "/tmp/larkspur-cache")


def cache_path(template, params):
    name = hashlib.md5((template + repr(sorted(params.items()))).encode(), usedforsecurity=False).hexdigest()
    return os.path.join(CACHE_DIR, name + ".pdf")
