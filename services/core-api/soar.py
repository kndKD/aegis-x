import ipaddress
import os
import subprocess
from typing import Dict, Set


class SOAREngine:
    def __init__(self):
        self.dry_run = os.getenv("SOAR_DRY_RUN", "true").lower() == "true"
        self.blocked_ips: Set[str] = set()

    def _is_safe_to_block(self, ip: str) -> bool:
        """Prevent accidentally blocking loopback or invalid addresses."""
        try:
            addr = ipaddress.ip_address(ip)
            return not (addr.is_loopback or addr.is_unspecified)
        except ValueError:
            return False

    def block_ip(self, ip: str, reason: str) -> Dict[str, object]:
        if not self._is_safe_to_block(ip):
            return {"action": "skipped", "ip": ip, "reason": "Protected/local IP"}

        if ip in self.blocked_ips:
            return {"action": "already_blocked", "ip": ip}

        self.blocked_ips.add(ip)

        if self.dry_run:
            return {
                "action": "dry_run_block",
                "ip": ip,
                "reason": reason,
                "command": f'netsh advfirewall firewall add rule name="AEGISX_BLOCK_{ip}" dir=out action=block remoteip={ip}',
            }

        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name=AEGISX_BLOCK_{ip}",
            "dir=out", "action=block", f"remoteip={ip}",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return {
            "action": "blocked" if result.returncode == 0 else "failed",
            "ip": ip,
            "reason": reason,
            "stderr": result.stderr.strip(),
        }
