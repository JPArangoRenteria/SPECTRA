from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    source: str
    category: str
    value: Any
    detail: str = ""
    timestamp: str = field(default_factory=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "category": self.category, "value": self.value,
                "detail": self.detail, "timestamp": self.timestamp}


@dataclass
class Investigation:
    target: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"target": self.target, "generated_at": utcnow(),
                "findings": [item.to_dict() for item in self.findings], "errors": self.errors}
