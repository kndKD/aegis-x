from fastapi import FastAPI, Header, HTTPException, Request
from typing import Optional

from audit_log import ImmutableAuditLog
from auth import ZeroTrustAuth
from pqc_crypto import PQCCryptoEngine
from rate_limiter import SlidingWindowRateLimiter
from schemas import OTPRequest, OTPVerify, TelemetryEvent
from soar import SOAREngine

app = FastAPI(title="AEGIS X Core - Zero-Trust AI SOC Gateway", version="2.0.0")

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=
    [

     "http://localhost:3000",
     "http://127.0.0.1:3000",
     "http://localhost:4000",
     "http://127.0.0.1:4000",
     
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


audit = ImmutableAuditLog()
auth = ZeroTrustAuth()
pqc = PQCCryptoEngine()
limiter = SlidingWindowRateLimiter(max_requests=120, window_seconds=60.0)
soar = SOAREngine()

SUSPICIOUS_PARENTS = {"winword.exe", "excel.exe", "chrome.exe", "msedge.exe", "outlook.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe"}
C2_PORTS = {4444, 1337, 5555, 6666, 9001}


def _check_rate_limit(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    allowed, _ = limiter.allow(client_ip)
    if not allowed:
        audit.append("RATE_LIMIT", "MEDIUM", client_ip, {"path": str(request.url.path)})
        raise HTTPException(status_code=429, detail="Rate limit exceeded.")


@app.get("/health")
def health():
    ok, msg = audit.verify_chain()
    return {
        "status": "online",
        "system": "AEGIS X Core v2.0",
        "pqc": pqc.status(),
        "audit_integrity": {"ok": ok, "message": msg},
        "soar_dry_run": soar.dry_run,
    }


@app.post("/api/v1/auth/otp/request")
def request_otp(body: OTPRequest, request: Request):
    _check_rate_limit(request)
    code, ttl = auth.generate_otp(body.username)
    audit.append("OTP_ISSUED", "INFO", body.username, {"ttl_seconds": ttl})
    # Dev mode only: return OTP in response so you can test locally
    return {"username": body.username, "otp_dev_only": code, "expires_in_seconds": ttl}


@app.post("/api/v1/auth/otp/verify")
def verify_otp(body: OTPVerify, request: Request):
    _check_rate_limit(request)
    ok, msg = auth.verify_otp(body.username, body.code)
    severity = "INFO" if ok else "MEDIUM"
    audit.append("OTP_VERIFY", severity, body.username, {"success": ok, "reason": msg})
    if not ok:
        raise HTTPException(status_code=401, detail=msg)
    return {"verified": True, "username": body.username, "role": body.role}


@app.post("/api/v1/ingest")
def ingest_telemetry(
    event: TelemetryEvent,
    request: Request,
    x_aegis_token: Optional[str] = Header(default=None),
):
    _check_rate_limit(request)

    if not auth.verify_edge_token(x_aegis_token or ""):
        audit.append("UNAUTHORIZED_INGEST", "HIGH", event.hostname, {"reason": "Invalid edge token"})
        raise HTTPException(status_code=401, detail="Invalid or missing X-AEGIS-TOKEN.")

    payload = event.model_dump()
    if event.pqc_signature and not pqc.verify_payload(payload, event.pqc_signature):
        audit.append("PQC_SIG_FAILED", "CRITICAL", event.hostname, {"process": event.process})
        raise HTTPException(status_code=403, detail="PQC signature verification failed.")

    proc = event.process.lower()
    parent = event.parent.lower()
    threat_level = "NORMAL"
    reason = "Standard activity"
    soar_result = None

    if parent in SUSPICIOUS_PARENTS and proc in SHELLS:
        threat_level = "CRITICAL"
        reason = f"Suspicious Parent-Child: {parent} spawned {proc}"
        soar_result = soar.block_ip(event.remote_ip, reason)
    elif event.remote_port in C2_PORTS:
        threat_level = "HIGH"
        reason = f"Known C2 Port Detected: {event.remote_port}"
        soar_result = soar.block_ip(event.remote_ip, reason)

    audit.append(
        event_type="TELEMETRY_EVENT",
        severity=threat_level,
        source=event.hostname,
        details={
            "process": event.process,
            "parent": event.parent,
            "remote_ip": event.remote_ip,
            "remote_port": event.remote_port,
            "reason": reason,
            "soar": soar_result,
        },
    )

    return {
        "received": True,
        "threat_level": threat_level,
        "reason": reason,
        "soar": soar_result,
    }
