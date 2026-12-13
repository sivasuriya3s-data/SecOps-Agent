"""Tail the Wazuh manager's alerts.json and publish each alert to NATS for one tenant.
Run: python -m secops_api.connectors.wazuh_shipper   (env: NATS_URL, WAZUH_TENANT, ALERTS_FILE)
shortcut: follows the file by polling and does not survive log rotation with a saved offset; use
the Wazuh filebeat/indexer or an offset store before relying on it."""

import asyncio
import json
import os
import time
from collections.abc import Iterator
from pathlib import Path

from ..ingest.bus import NatsBus
from .wazuh import read_alerts, to_case_alert


def follow(path: Path, from_start: bool = False) -> Iterator[str]:
    with path.open() as f:
        if not from_start:
            f.seek(0, 2)
        while True:
            ln = f.readline()
            if ln:
                yield ln
            else:
                time.sleep(1)


async def main() -> None:
    bus, tenant = NatsBus(os.environ["NATS_URL"]), os.environ["WAZUH_TENANT"]
    lines = follow(Path(os.environ.get("ALERTS_FILE", "/alerts/alerts.json")))
    loop = asyncio.get_running_loop()
    while True:
        flat = await loop.run_in_executor(None, lambda: next(read_alerts(lines, min_level=5)))
        await bus.publish(
            f"t.{tenant}.raw.wazuh",
            {"tenant": tenant, "source": "wazuh", "raw": flat, "case": to_case_alert(flat)},
        )
        print(json.dumps({"shipped": flat["wazuh_id"], "host": flat["host"]}), flush=True)


if __name__ == "__main__":
    asyncio.run(main())
