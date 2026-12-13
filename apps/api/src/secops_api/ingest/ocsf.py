"""Minimal OCSF subset. Everything above the connector layer speaks this."""

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

# OCSF class_uid values we support.
CLASSES = {
    "authentication": 3002,
    "process_activity": 1007,
    "network_activity": 4001,
    "detection_finding": 2004,
}


class OcsfEvent(BaseModel):
    tenant_id: UUID
    class_uid: int
    class_name: Literal[
        "authentication", "process_activity", "network_activity", "detection_finding"
    ]
    time: datetime
    severity_id: int = Field(ge=0, le=6, default=1)
    source: str
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    process_name: str | None = None
    cmd_line: str | None = None
    file_sha256: str | None = None
    message: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, _: Any) -> None:
        if CLASSES[self.class_name] != self.class_uid:
            raise ValueError("class_uid does not match class_name")


def epoch(v: Any) -> datetime:
    if isinstance(v, int | float):
        return datetime.fromtimestamp(v, UTC)
    return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
