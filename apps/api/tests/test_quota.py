import pytest

from secops_api.errors import ApiError
from secops_api.quota import TenantLimiter


def test_burst_then_limited_per_tenant_and_refills() -> None:
    now = [0.0]
    lim = TenantLimiter(rate=1, burst=2, clock=lambda: now[0])
    lim.check("a")
    lim.check("a")
    with pytest.raises(ApiError) as e:
        lim.check("a")
    assert e.value.status == 429
    lim.check("b")  # another tenant is unaffected
    now[0] = 1.0
    lim.check("a")  # refilled
    assert lim.usage == {"a": 3, "b": 1}
