"""Contract tests against the real lab (deploy/lab). Set WAZUH_API_URL=https://localhost:55000 and
LAB_EXEC="wsl docker exec" (or "docker exec"). Credentials are Wazuh's documented defaults."""

import os
import shlex
import subprocess
import time

import pytest

from secops_api.connectors.wazuh import WazuhEdr, read_alerts, to_case_alert

URL = os.environ.get("WAZUH_API_URL")
EXEC = shlex.split(os.environ.get("LAB_EXEC", "docker exec"))
pytestmark = pytest.mark.skipif(not URL, reason="needs the Wazuh lab (WAZUH_API_URL)")


def run(container: str, cmd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*EXEC, container, "sh", "-c", cmd], capture_output=True, text=True)  # noqa: S603


def can_reach_internet() -> bool:
    return (
        run("secops-lab-lab-host-1", "curl -s -m 4 -o /dev/null http://example.com").returncode == 0
    )


def test_real_attack_alert_is_read_and_converted() -> None:
    run("secops-lab-lab-host-1", "echo x > /opt/lab/atomic-$(date +%s).sh")
    time.sleep(15)
    raw = run("secops-lab-wazuh-manager-1", "cat /var/ossec/logs/alerts/alerts.json").stdout
    flat = [
        a
        for a in read_alerts(iter(raw.splitlines()))
        if a["host"] == "lab-host" and a["rule_id"] == "554"
    ]
    assert flat, "no FIM alert from the lab host"
    case = to_case_alert(flat[-1])
    assert case["host"] == "lab-host" and case["severity"] == 1 and "/opt/lab/" in flat[-1]["path"]


def test_real_isolation_blocks_traffic_and_release_restores_it() -> None:
    edr = WazuhEdr(URL, "wazuh", "wazuh", verify=False)  # type: ignore[arg-type]
    assert edr.get_host("lab-host")["status"] == "active"  # type: ignore[index]
    assert can_reach_internet(), (
        "lab host should have egress before isolation (skip if no internet)"
    )
    assert edr.isolate_host("lab-host")
    try:
        for _ in range(10):  # the command travels manager -> agent
            if "SECOPS_ISOLATE" in run("secops-lab-lab-host-1", "iptables -S").stdout:
                break
            time.sleep(1)
        assert "SECOPS_ISOLATE" in run("secops-lab-lab-host-1", "iptables -S").stdout
        assert not can_reach_internet()
        assert (
            run(
                "secops-lab-lab-host-1", "timeout 3 bash -c 'exec 3<>/dev/tcp/wazuh-manager/1514'"
            ).returncode
            == 0
        )  # still managed
    finally:
        assert edr.release_host("lab-host")
    for _ in range(10):
        if "SECOPS_ISOLATE" not in run("secops-lab-lab-host-1", "iptables -S").stdout:
            break
        time.sleep(1)
    assert "SECOPS_ISOLATE" not in run("secops-lab-lab-host-1", "iptables -S").stdout
    assert can_reach_internet()
