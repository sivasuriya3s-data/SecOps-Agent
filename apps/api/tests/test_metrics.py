from fastapi.testclient import TestClient

from secops_api.main import app


def test_metrics_exposes_request_counts_by_route_template():
    c = TestClient(app)
    assert c.get("/healthz").status_code == 200
    body = c.get("/metrics").text
    assert 'secops_http_requests_total{method="GET",route="/healthz",code="2xx"}' in body
    assert "secops_http_request_seconds_bucket" in body
    assert "secops_uptime_seconds" in body


def test_metrics_does_not_count_itself_or_leak_raw_paths():
    c = TestClient(app)
    c.get("/no/such/path/123")
    body = c.get("/metrics").text
    assert 'route="/metrics"' not in body
    assert "/no/such/path/123" not in body
