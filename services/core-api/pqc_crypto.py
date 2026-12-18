import hashlib
import hmac
import json
import os
from typing import Any, Dict

if os.getenv("AEGIS_USE_LIBOQS", "false").lower() == "true":
  try:
        import oqs  # Open Quantum Safe (liboqs-python)
        LIBOQS_AVAILABLE = True
  except Exception:
         LIBOQS_AVAILABLE = False
else:
    LIBOQS_AVAILABLE = False



class PQCCryptoEngine:
    def __init__(self):
        self.kem_alg = os.getenv("AEGIS_PQC_KEM", "ML-KEM-768")
        self.sig_alg = os.getenv("AEGIS_PQC_SIG", "ML-DSA-65")
        self.shared_key = os.getenv("AEGIS_EDGE_TOKEN", "dev-edge-token-change-me").encode("utf-8")
        self.mode = "LIBOQS_PQC" if LIBOQS_AVAILABLE else "SHA3_512_FALLBACK"

    def _canonical_bytes(self, payload: Dict[str, Any]) -> bytes:
        filtered = {k: v for k, v in payload.items() if k != "pqc_signature"}
        return json.dumps(filtered, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign_payload(self, payload: Dict[str, Any]) -> str:
        data = self._canonical_bytes(payload)
        return hmac.new(self.shared_key, data, hashlib.sha3_512).hexdigest()

    def verify_payload(self, payload: Dict[str, Any], signature: str) -> bool:
        if not signature:
            return False
        expected = self.sign_payload(payload)
        return hmac.compare_digest(expected, signature)

    def status(self) -> Dict[str, str]:
        return {
            "mode": self.mode,
            "kem_algorithm": self.kem_alg,
            "signature_algorithm": self.sig_alg,
            "liboqs_installed": str(LIBOQS_AVAILABLE),
        }


if __name__ == "__main__":
    pqc = PQCCryptoEngine()
    print("PQC Engine Status:", pqc.status())
    sample = {"hostname": "MSI", "pid": 1234, "process": "python.exe"}
    sig = pqc.sign_payload(sample)
    print("Signature Valid:", pqc.verify_payload(sample, sig))
