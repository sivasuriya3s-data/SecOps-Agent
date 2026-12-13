from typing import Literal

from pydantic import BaseModel, Field, field_validator


class Verdict(BaseModel):
    verdict: Literal["true_positive", "suspicious", "false_positive"]
    confidence: float = Field(ge=0, le=1)
    reasons: list[str] = Field(min_length=1)
    evidence: list[str] = Field(default_factory=list)  # ids of events from the alert
    stage: str = ""
    mitre: list[str] = Field(default_factory=list)

    @field_validator("reasons")
    @classmethod
    def _nonempty(cls, v: list[str]) -> list[str]:
        if any(not r.strip() for r in v):
            raise ValueError("empty reason")
        return v


class Hypothesis(BaseModel):
    hypothesis: str
    mitre: list[str]
    evidence_plan: list[str] = Field(min_length=1)
    evidence: list[str] = Field(min_length=1)  # ids of events from the alert that support it
