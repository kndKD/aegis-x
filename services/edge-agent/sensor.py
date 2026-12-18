import hashlib
import hmac
import json
import os
import socket
import time
import psutil
import requests

CORE_URL = os.getenv("AEGIS_CORE_URL", "http://127.0.0.1:8000/api/v1/ingest")
EDGE_TOKEN = os.getenv("AEGIS_EDGE_TOKEN", "dev-edge-token-change-me")
HOSTNAME = socket.gethostname()


def sign_payload(payload: dict) -> str:
    filtered = {k: v for k, v in payload.items() if k != "pqc_signature"}
    canonical = json.dumps(filtered, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(EDGE_TOKEN.encode("utf-8"), canonical, hashlib.sha3_512).hexdigest()


def collect_and_send():
    print(f"🛡️ AEGIS X Hardened Edge Sensor active on [{HOSTNAME}]...")
    headers = {"X-AEGIS-TOKEN": EDGE_TOKEN}

    while True:
        for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline"]):
            try:
                conns = proc.net_connections(kind="inet")
                for conn in conns:
                    if conn.status == "ESTABLISHED" and conn.raddr:
                        if not conn.raddr.ip.startswith("127."):
                            parent_name = "unknown"
                            if proc.info["ppid"]:
                                try:
                                    parent_name = psutil.Process(proc.info["ppid"]).name()
                                except (psutil.NoSuchProcess, psutil.AccessDenied):
                                    pass

                            payload = {
                                "hostname": HOSTNAME,
                                "pid": proc.info["pid"],
                                "process": proc.info["name"] or "unknown",
                                "parent": parent_name,
                                "remote_ip": conn.raddr.ip,
                                "remote_port": conn.raddr.port,
                                "cmdline": " ".join(proc.info["cmdline"] or [])[:200],
                            }
                            payload["pqc_signature"] = sign_payload(payload)

                            try:
                                requests.post(CORE_URL, json=payload, headers=headers, timeout=1)
                            except requests.RequestException:
                                pass
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        time.sleep(2)


if __name__ == "__main__":
    collect_and_send()
