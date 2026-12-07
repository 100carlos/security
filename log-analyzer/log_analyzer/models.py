"""Data models shared by parsers, detectors and reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass(frozen=True)
class AuthEvent:
    """A single authentication attempt parsed from an SSH auth log."""

    timestamp: datetime
    host: str
    source_ip: str
    username: str
    success: bool
    invalid_user: bool = False
    method: str = "password"
    raw: str = ""

    @property
    def is_attempt(self) -> bool:
        """True for real password/key attempts; False for bare 'Invalid user' notices."""
        return self.method != "none"


@dataclass(frozen=True)
class WebRequest:
    """A single HTTP request parsed from an Apache/Nginx combined log."""

    timestamp: datetime
    source_ip: str
    method: str
    path: str
    status: int
    size: int
    referrer: str
    user_agent: str
    raw: str = ""


@dataclass
class Finding:
    """Something suspicious a detector found."""

    rule: str
    title: str
    severity: Severity
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    description: str
    mitre: str = ""
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name
        data["first_seen"] = self.first_seen.isoformat()
        data["last_seen"] = self.last_seen.isoformat()
        return data
