import ipaddress
import re
from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator

SAFE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9._\-\\/: ]+$")


class TelemetryEvent(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=64)
    pid: int = Field(..., ge=0, le=4_194_304)
    process: str = Field(..., min_length=1, max_length=128)
    parent: str = Field(..., min_length=1, max_length=128)
    remote_ip: str = Field(..., min_length=7, max_length=45)
    remote_port: int = Field(..., ge=1, le=65_535)
    cmdline: str = Field(default="", max_length=512)
    pqc_signature: Optional[str] = Field(default=None, max_length=8192)

    @field_validator("hostname", "process", "parent")
    @classmethod
    def sanitize_names(cls, v: str) -> str:
        v = v.strip()
        if not SAFE_NAME_PATTERN.match(v):
            raise ValueError("Invalid characters detected in identifier field.")
        return v

    @field_validator("remote_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        ipaddress.ip_address(v.strip())
        return v.strip()

    @field_validator("cmdline")
    @classmethod
    def strip_control_chars(cls, v: str) -> str:
        # Remove null bytes and non-printable control characters
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", v)
        return cleaned.strip()


class OTPRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)


class OTPVerify(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    code: str = Field(..., pattern=r"^\d{6}$")
    role: Literal["admin", "analyst", "viewer"] = "analyst"
