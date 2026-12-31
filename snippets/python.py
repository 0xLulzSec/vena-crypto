# pip install cryptography
import base64, hashlib, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD = b"vena-tools-v1"

def _key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, 32)

def encrypt(password: str, plaintext: str) -> str:
    salt, nonce = os.urandom(16), os.urandom(12)
    sealed = AESGCM(_key(password, salt)).encrypt(nonce, plaintext.encode(), AAD)
    return base64.b64encode(salt + nonce + sealed).decode()

def decrypt(password: str, payload_b64: str) -> str:
    payload = base64.b64decode(payload_b64, validate=True)
    if len(payload) < 16 + 12 + 16:
        raise ValueError("payload too short")
    salt, nonce, sealed = payload[:16], payload[16:28], payload[28:]
    return AESGCM(_key(password, salt)).decrypt(nonce, sealed, AAD).decode()
