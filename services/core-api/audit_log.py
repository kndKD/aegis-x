import hashlib
import json
import os
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, Tuple


class ImmutableAuditLog:
    def __init__(self, log_path: str = "D:/AEGIS/aegis-x/logs/audit/aegis_audit.jsonl"):
        self.log_path = log_path
        self._lock = Lock()
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)

    def _compute_hash(self, record: Dict[str, Any]) -> str:
        """Compute deterministic SHA-256 hash for a log entry."""
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _get_last_hash(self) -> str:
        """Read the hash of the most recent entry, or GENESIS hash if empty."""
        if not os.path.exists(self.log_path) or os.path.getsize(self.log_path) == 0:
            return "0" * 64

        last_line = ""
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last_line = line
        if not last_line:
            return "0" * 64

        try:
            last_entry = json.loads(last_line)
            return last_entry.get("entry_hash", "0" * 64)
        except json.JSONDecodeError:
            return "TAMPERED"

    def append(self, event_type: str, severity: str, source: str, details: Dict[str, Any]) -> Dict[str, Any]:
        """Append a new tamper-evident log entry chained to the previous entry's hash."""
        with self._lock:
            prev_hash = self._get_last_hash()
            payload = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "severity": severity,
                "source": source,
                "details": details,
                "prev_hash": prev_hash,
            }
            entry_hash = self._compute_hash(payload)
            entry = {**payload, "entry_hash": entry_hash}

            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")

            return entry

    def verify_chain(self) -> Tuple[bool, str]:
        """Verify integrity of the entire SHA-256 log chain."""
        if not os.path.exists(self.log_path):
            return True, "Log file does not exist yet (clean state)."

        expected_prev_hash = "0" * 64
        line_num = 0

        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                line_num += 1
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return False, f"Corrupted JSON at line {line_num}."

                recorded_hash = entry.pop("entry_hash", None)
                if entry.get("prev_hash") != expected_prev_hash:
                    return False, f"Hash chain broken at line {line_num} (prev_hash mismatch)."

                recalculated_hash = self._compute_hash(entry)
                if recorded_hash != recalculated_hash:
                    return False, f"Tampering detected at line {line_num} (entry_hash mismatch)."

                expected_prev_hash = recorded_hash

        return True, f"Audit log integrity verified ({line_num} entries intact)."


if __name__ == "__main__":
    audit = ImmutableAuditLog()
    audit.append(
        event_type="SYSTEM_BOOT",
        severity="INFO",
        source="core-api",
        details={"message": "AEGIS X Immutable Audit Log initialized"},
    )
    ok, msg = audit.verify_chain()
    print(f"Integrity Check: {ok} | {msg}")
