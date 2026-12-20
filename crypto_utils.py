import base64
import hashlib
import hmac
from cryptography.fernet import Fernet, InvalidToken


def derive_fernet_key(raw_key: str) -> bytes:
    if raw_key:
        candidate = raw_key.strip().encode("utf-8")
        try:
            Fernet(candidate)
            return candidate
        except Exception:
            digest = hashlib.sha256(candidate).digest()
            return base64.urlsafe_b64encode(digest)
    digest = hashlib.sha256(b"default-dev-fernet-key").digest()
    return base64.urlsafe_b64encode(digest)


class FieldCipher:
    def __init__(self, raw_key: str):
        self._fernet = Fernet(derive_fernet_key(raw_key))

    def encrypt(self, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        return self._fernet.encrypt(value.encode("utf-8")).decode("utf-8")

    def decrypt(self, token: str | None) -> str | None:
        if not token:
            return None
        try:
            return self._fernet.decrypt(token.encode("utf-8")).decode("utf-8")
        except InvalidToken:
            return "[DECRYPTION_ERROR]"


def compute_price_hmac(secret_key: str, tour_id: int, base_price: str) -> str:
    payload = f"{tour_id}:{base_price}".encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_price_hmac(secret_key: str, tour_id: int, base_price: str, signature: str | None) -> bool:
    if not signature:
        return False
    expected = compute_price_hmac(secret_key, tour_id, base_price)
    return hmac.compare_digest(expected, signature)
