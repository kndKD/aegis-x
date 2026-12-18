import hashlib
import hmac
import json
import os
import requests

CORE_URL = os.getenv("AEGIS_CORE_URL", "http://127.0.0.1:8000/api/v1/ingest")
EDGE_TOKEN = os.getenv("AEGIS_EDGE_TOKEN", "dev-edge-token-change-me")


def sign_payload(payload: dict) -> str:
    filtered = {k: v for k, v in payload.items() if k != "pqc_signature"}
    canonical = json.dumps(filtered, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(EDGE_TOKEN.encode("utf-8"), canonical, hashlib.sha3_512).hexdigest()


def run_tests():
    print("🧪 Starting AEGIS X Purple Team Security Tests...\n")

    # Test 1: Unauthorized ingest (No token)
    bad_event = {
        "hostname": "FAKE-HOST",
        "pid": 1111,
        "process": "cmd.exe",
        "parent": "explorer.exe",
        "remote_ip": "1.2.3.4",
        "remote_port": 80,
    }
    r1 = requests.post(CORE_URL, json=bad_event)
    print(f"[Test 1 - No Token] HTTP {r1.status_code} | {r1.json()}")

    # Test 2: Signed Macro Malware Attack (CRITICAL)
    headers = {"X-AEGIS-TOKEN": EDGE_TOKEN}
    macro_attack = {
        "hostname": "MSI-TEST-PC",
        "pid": 9991,
        "process": "powershell.exe",
        "parent": "winword.exe",
        "remote_ip": "185.220.101.4",
        "remote_port": 443,
        "cmdline": "powershell.exe -EncodedCommand JABjAGwAaQBlAG4AdAA=",
    }
    macro_attack["pqc_signature"] = sign_payload(macro_attack)
    r2 = requests.post(CORE_URL, json=macro_attack, headers=headers)
    print(f"[Test 2 - Macro Malware] HTTP {r2.status_code} | {r2.json()}")

    # Test 3: Signed C2 Port 4444 Connection (HIGH)
    c2_attack = {
        "hostname": "MSI-TEST-PC",
        "pid": 9992,
        "process": "unknown_payload.exe",
        "parent": "explorer.exe",
        "remote_ip": "45.155.205.99",
        "remote_port": 4444,
        "cmdline": "unknown_payload.exe --connect",
    }
    c2_attack["pqc_signature"] = sign_payload(c2_attack)
    r3 = requests.post(CORE_URL, json=c2_attack, headers=headers)
    print(f"[Test 3 - C2 Port 4444] HTTP {r3.status_code} | {r3.json()}")


if __name__ == "__main__":
    run_tests()
