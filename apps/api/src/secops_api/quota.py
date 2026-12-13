"""Per-tenant rate limit (token bucket) and usage metering. One noisy tenant must not starve others."""

import time
from collections import defaultdict
from threading import Lock

from .errors import ApiError
from .settings import get_settings


class TenantLimiter:
    # shortcut: in-process buckets, so the limit is per API replica; move to Redis when scaling out.
    def __init__(self, rate: float = 20.0, burst: int = 60, clock=time.monotonic) -> None:  # type: ignore[no-untyped-def]
        self.rate, self.burst, self.clock = rate, burst, clock
        self.tokens: dict[str, tuple[float, float]] = {}
        self.usage: dict[str, int] = defaultdict(int)
        self.lock = Lock()

    def check(self, tenant: str) -> None:
        with self.lock:
            now = self.clock()
            tok, last = self.tokens.get(tenant, (float(self.burst), now))
            tok = min(self.burst, tok + (now - last) * self.rate)
            if tok < 1:
                self.tokens[tenant] = (tok, now)
                raise ApiError(429, "rate_limited", "Tenant request quota exceeded")
            self.tokens[tenant] = (tok - 1, now)
            self.usage[tenant] += 1


limiter = TenantLimiter(get_settings().rate_limit_rps, get_settings().rate_limit_burst)
