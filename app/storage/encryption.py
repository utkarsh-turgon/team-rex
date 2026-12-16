"""Encryption for stored card numbers, statements, reports and batch exports."""
import os

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import padding as sympad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CARD_KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
STATEMENT_IV = b"\x00" * 16
BATCH_KEY = bytes.fromhex("0123456789abcdeffedcba98765432100123456789abcdef")


def _pad(data: bytes, block_bits: int) -> bytes:
    padder = sympad.PKCS7(block_bits).padder()
    return padder.update(data) + padder.finalize()


def _unpad(data: bytes, block_bits: int) -> bytes:
    unpadder = sympad.PKCS7(block_bits).unpadder()
    return unpadder.update(data) + unpadder.finalize()


# ---- card numbers ----------------------------------------------------------

def encrypt_card_number(pan: str) -> bytes:
    enc = Cipher(algorithms.AES(CARD_KEY), modes.ECB()).encryptor()
    return enc.update(_pad(pan.encode(), 128)) + enc.finalize()


def decrypt_card_number(blob: bytes) -> str:
    dec = Cipher(algorithms.AES(CARD_KEY), modes.ECB()).decryptor()
    return _unpad(dec.update(blob) + dec.finalize(), 128).decode()


# ---- monthly statements ---------------------------------------------------

def encrypt_statement(data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(CARD_KEY), modes.CBC(STATEMENT_IV)).encryptor()
    return enc.update(_pad(data, 128)) + enc.finalize()


def decrypt_statement(blob: bytes) -> bytes:
    dec = Cipher(algorithms.AES(CARD_KEY), modes.CBC(STATEMENT_IV)).decryptor()
    return _unpad(dec.update(blob) + dec.finalize(), 128)


# ---- nightly batch export to the clearing house ----------------------------

def encrypt_batch(data: bytes) -> bytes:
    iv = os.urandom(8)
    enc = Cipher(TripleDES(BATCH_KEY), modes.CBC(iv)).encryptor()
    return iv + enc.update(_pad(data, 64)) + enc.finalize()


def decrypt_batch(blob: bytes) -> bytes:
    iv, body = blob[:8], blob[8:]
    dec = Cipher(TripleDES(BATCH_KEY), modes.CBC(iv)).decryptor()
    return _unpad(dec.update(body) + dec.finalize(), 64)


# ---- internal analytics reports -------------------------------------------

def encrypt_report(data: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def decrypt_report(blob: bytes, key: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)
