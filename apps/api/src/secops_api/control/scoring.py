"""Detection confidence = signal quality x tool trust, banded."""

TOOL_TRUST = {"edr": 0.9, "siem": 0.7, "sigma": 0.6, "llm": 0.5, "unknown": 0.3}


def score(signal_quality: float, tool: str) -> float:
    if not 0 <= signal_quality <= 1:
        raise ValueError("signal_quality must be in [0,1]")
    return round(signal_quality * TOOL_TRUST.get(tool, TOOL_TRUST["unknown"]), 4)


def band(s: float) -> str:
    return "Low" if s < 0.4 else "Medium" if s < 0.65 else "High" if s < 0.85 else "Critical"
