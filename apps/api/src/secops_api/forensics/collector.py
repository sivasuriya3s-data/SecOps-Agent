"""Forensic collection (Velociraptor). Profiles: light / standard / deep. Deep is tier-gated."""

from typing import Protocol

PROFILES: dict[str, list[str]] = {
    "light": ["processes", "netstat"],
    "standard": ["processes", "netstat", "autoruns", "prefetch", "auth_logs"],
    "deep": ["processes", "netstat", "autoruns", "prefetch", "auth_logs", "memory_image", "mft"],
}


class ProfileNotAllowed(Exception):
    pass


def allowed_profile(profile: str, host_tier: int | None, approved: bool = False) -> None:
    """Deep collection is heavy and intrusive: only on Tier 0/1 assets (where the risk justifies
    it), or with explicit approval. Unknown tier is treated as not eligible."""
    if profile not in PROFILES:
        raise ProfileNotAllowed(f"unknown profile {profile}")
    if profile == "deep" and not approved and (host_tier is None or host_tier > 1):
        raise ProfileNotAllowed("deep collection is limited to Tier 0/1 hosts or needs approval")


class Collector(Protocol):
    def collect(self, host: str, profile: str) -> dict[str, bytes]: ...


class FakeVelociraptor:
    """Synthetic artifacts, deterministic per host/artifact."""

    def collect(self, host: str, profile: str) -> dict[str, bytes]:
        return {a: f"synthetic {a} for {host}\n".encode() * 4 for a in PROFILES[profile]}


class VelociraptorClient:
    """shortcut: the real gRPC API client is not implemented; run collections via the
    Velociraptor GUI/API and ingest results through the vault until Phase 8 hardening."""

    def collect(self, host: str, profile: str) -> dict[str, bytes]:
        raise NotImplementedError("Velociraptor gRPC client not implemented")
