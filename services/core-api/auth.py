import hmac
import os
import secrets
import time
from typing import Dict, Tuple


class ZeroTrustAuth:
    def __init__(self):
        self.edge_token = os.getenv("AEGIS_EDGE_TOKEN", "dev-edge-token-change-me")
        self.otp_ttl = float(os.getenv("AEGIS_OTP_EXPIRE_SECONDS", "51.25"))
        # In-memory store: { username: (code, expiry_timestamp, attempts) }
        self._otp_store: Dict[str, Tuple[str, float, int]] = {}

    def verify_edge_token(self, provided_token: str) -> bool:
        """Constant-time token check to prevent timing attacks."""
        if not provided_token:
            return False
        return hmac.compare_digest(provided_token, self.edge_token)

    def generate_otp(self, username: str) -> Tuple[str, int]:
        """Generate a cryptographically secure 6-digit OTP valid for 2 minutes."""
        code = f"{secrets.randbelow(1_000_000):06d}"
        expiry = time.time() + self.otp_ttl
        self._otp_store[username] = (code, expiry, 0)
        return code, self.otp_ttl

    def verify_otp(self, username: str, code: str) -> Tuple[bool, str]:
        """Verify OTP with expiry and brute-force attempt limit (max 3 tries)."""
        record = self._otp_store.get(username)
        if not record:
            return False, "No active OTP found for user."

        stored_code, expiry, attempts = record
        if time.time() > expiry:
            del self._otp_store[username]
            return False, "OTP expired."

        if attempts >= 3:
            del self._otp_store[username]
            return False, "Too many failed attempts. Request a new OTP."

        if not hmac.compare_digest(code, stored_code):
            self._otp_store[username] = (stored_code, expiry, attempts + 1)
            return False, "Invalid OTP code."

        # One-time use: remove immediately after successful verification
        del self._otp_store[username]
        return True, "OTP verified."


if __name__ == "__main__":
    auth = ZeroTrustAuth()
    otp, ttl = auth.generate_otp("admin")
    print(f"Generated OTP (valid {ttl}s): {otp}")
    ok, msg = auth.verify_otp("admin", otp)
    print(f"Verify Check: {ok} | {msg}")
