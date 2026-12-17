"""Encrypted clinical notes. Notes are retained for 25 years."""
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

NOTES_KEY = bytes.fromhex("6c61726b737075722d6e6f7465732d6b65792d3230313921")[:16]


def encrypt_note(text):
    padder = padding.PKCS7(128).padder()
    data = padder.update(text.encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(NOTES_KEY), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def decrypt_note(blob):
    dec = Cipher(algorithms.AES(NOTES_KEY), modes.ECB()).decryptor()
    data = dec.update(blob) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return (unpadder.update(data) + unpadder.finalize()).decode()
