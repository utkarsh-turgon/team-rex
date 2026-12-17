"""Pulls lab results from the reference-lab partner over HTTPS."""
import ssl
import urllib.request

LAB_URL = "https://results.example-reflab.test/hl7/v2/feed"


def lab_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch_results(url=LAB_URL, timeout=10):
    with urllib.request.urlopen(url, context=lab_context(), timeout=timeout) as resp:
        return resp.read()
