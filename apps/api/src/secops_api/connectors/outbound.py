"""Outbound webhooks: response actions the platform has no native connector for, and notifications."""

import hashlib
import hmac
import json
import time
from typing import Any

import httpx


class ResponseHook:
    """Sends block/revoke/patch actions to the customer's SOAR, firewall or IdP automation.
    The receiver verifies X-SecOps-Signature = HMAC-SHA256(key, "<timestamp>.<body>") and must
    answer 2xx only when the action is really done; anything else is recorded as a failure."""

    def __init__(self, url: str, key: str, client: httpx.Client | None = None) -> None:
        self.url, self.key = url, key
        self.c = client or httpx.Client(timeout=20)

    def send(self, op: str, action: dict[str, Any]) -> None:
        body = json.dumps({"op": op, **action}, sort_keys=True)
        ts = str(int(time.time()))
        sig = hmac.new(self.key.encode(), f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()
        r = self.c.post(
            self.url,
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-SecOps-Timestamp": ts,
                "X-SecOps-Signature": sig,
            },
        )
        if not r.is_success:  # a redirect is not a success either
            raise httpx.HTTPStatusError("hook refused", request=r.request, response=r)

    def test(self) -> None:
        self.send("test", {})


class Notifier:
    def __init__(self, url: str, client: httpx.Client | None = None) -> None:
        self.url, self.c = url, client or httpx.Client(timeout=10)

    def send(self, message: str) -> None:
        # Alert text is attacker-influenced: escape Slack control characters (mentions, links).
        for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")):
            message = message.replace(a, b)
        r = self.c.post(self.url, json={"text": message})
        if not r.is_success:
            raise httpx.HTTPStatusError("notify refused", request=r.request, response=r)

    def test(self) -> None:
        self.send("SecOps Workbench: test notification")
