from typing import Any

import pytest

from secops_api.llm.gateway import ROUTES, LiteLLMBackend


class _R:
    class _C:
        class message:  # noqa: N801
            content = "ok"

    choices = [_C]


class FakeLitellm:
    def __init__(self, fail: set[str]) -> None:
        self.fail, self.calls = fail, []  # type: ignore[var-annotated]

    def completion(self, model: str, **kw: Any) -> Any:
        self.calls.append((model, kw["timeout"]))
        if model.split("/", 1)[1] in self.fail:
            raise TimeoutError("slow")
        return _R()

    def completion_cost(self, completion_response: Any) -> float:
        return 0.002


def backend(fail: set[str]) -> tuple[LiteLLMBackend, FakeLitellm]:
    b = LiteLLMBackend.__new__(LiteLLMBackend)
    b.litellm = FakeLitellm(fail)
    return b, b.litellm


def test_large_model_timeout_falls_back_to_small_with_a_timeout_set() -> None:
    b, fake = backend({ROUTES["large"]})
    c = b.complete(ROUTES["large"], [{"role": "user", "content": "x"}])
    assert c.text == "ok" and [m for m, _ in fake.calls][-1].endswith(ROUTES["small"])
    assert all(t > 0 for _, t in fake.calls)


def test_error_propagates_when_the_fallback_also_fails() -> None:
    b, _ = backend({ROUTES["large"], ROUTES["small"]})
    with pytest.raises(TimeoutError):
        b.complete(ROUTES["large"], [{"role": "user", "content": "x"}])
