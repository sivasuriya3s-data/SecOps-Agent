import json

import httpx

from secops_api.connectors.wazuh import WazuhEdr, read_alerts, to_case_alert

ALERT = {
    "timestamp": "2026-12-13T10:00:00.000+0000",
    "id": "1765620000.123",
    "rule": {
        "id": "554",
        "level": 5,
        "description": "File added to the system.",
        "mitre": {"id": ["T1053"]},
    },
    "agent": {"id": "001", "name": "lab-host"},
    "syscheck": {"path": "/etc/cron.d/backdoor"},
}


def test_alert_becomes_a_case_ready_event_and_junk_lines_are_skipped() -> None:
    lines = [
        "not json",
        json.dumps({"rule": {}}),
        json.dumps(ALERT),
        json.dumps({**ALERT, "rule": {**ALERT["rule"], "level": 3}}),
    ]
    flat = list(read_alerts(iter(lines)))
    assert (
        len(flat) == 1
        and flat[0]["host"] == "lab-host"
        and flat[0]["path"] == "/etc/cron.d/backdoor"
    )
    case = to_case_alert(flat[0])
    assert (
        case["severity"] == 1
        and case["host"] == "lab-host"
        and case["wazuh_id"] == "1765620000.123"
    )


def test_isolate_calls_active_response_on_the_right_agent() -> None:
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.path == "/security/user/authenticate":
            return httpx.Response(200, text="tok")
        if req.url.path == "/agents":
            return httpx.Response(
                200, json={"data": {"affected_items": [{"id": "001", "name": "lab-host"}]}}
            )
        return httpx.Response(200, json={"data": {"total_affected_items": 1}})

    e = WazuhEdr(
        "https://w", "u", "p", httpx.Client(base_url="https://w", transport=httpx.MockTransport(h))
    )
    assert e.isolate_host("lab-host") and e.is_isolated("lab-host")
    ar = [r for r in seen if r.url.path == "/active-response"][0]
    assert (
        ar.url.params["agents_list"] == "001"
        and json.loads(ar.content)["command"] == "!secops-isolate"
    )
