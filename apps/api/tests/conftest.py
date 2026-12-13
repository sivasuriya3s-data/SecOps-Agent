import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

API_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def pg_urls(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, str]]:
    """(owner_url, app_url). CI sets TEST_DATABASE_URL to a service container as superuser;
    locally an embedded Postgres (pgserver) is started."""
    base = os.environ.get("TEST_DATABASE_URL")
    server = None
    if not base:
        import pgserver

        server = pgserver.get_server(tmp_path_factory.mktemp("pg"), cleanup_mode="stop")
        base = server.get_uri().replace("postgresql://", "postgresql+psycopg://", 1)
    admin = create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text("DROP ROLE IF EXISTS secops_app"))
        c.execute(text("CREATE ROLE secops_app LOGIN PASSWORD 'secops_app'"))
    env = {**os.environ, "SECOPS_MIGRATION_URL": base}
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"], cwd=API_DIR, env=env, check=True
    )
    host = admin.url.set(username="secops_app", password="secops_app")  # noqa: S106
    yield base, host.render_as_string(hide_password=False)
    admin.dispose()
    if server:
        server.cleanup()


@pytest.fixture
def tenant(pg_urls: tuple[str, str]):  # type: ignore[no-untyped-def]
    """A fresh tenant row plus an engine using the restricted app role."""
    from uuid import uuid4

    owner, app = pg_urls
    tid = uuid4()
    with create_engine(owner).begin() as c:
        c.execute(
            text("INSERT INTO tenants (id, name) VALUES (:i, :n)"), {"i": tid, "n": f"t-{tid}"}
        )
    return tid, create_engine(app)


@pytest.fixture(scope="session")
def opa_url() -> Iterator[str]:
    """OPA with the repo's Rego. CI sets OPA_URL; locally we run OPA in Docker inside WSL."""
    import shutil
    import time

    import httpx

    if url := os.environ.get("OPA_URL"):
        yield url
        return
    if not shutil.which("wsl"):
        pytest.skip("no OPA available")
    policy = Path(__file__).resolve().parents[3] / "policy"
    posix = policy.as_posix()  # C:/x/y -> /mnt/c/x/y
    wsl_path = f"/mnt/{posix[0].lower()}{posix[2:]}"
    proc = subprocess.Popen(  # stays in the foreground so the WSL VM does not idle out
        [
            "wsl",
            "docker",
            "run",
            "--rm",
            "--name",
            "secops-opa-test",
            "-p",
            "18181:8181",
            "-v",
            f"{wsl_path}:/p:ro",
            "openpolicyagent/opa:latest",
            "run",
            "-s",
            "-a",
            "0.0.0.0:8181",
            "/p",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = "http://localhost:18181"
    try:
        for _ in range(60):
            try:
                if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(1)
        else:
            pytest.skip("OPA did not start")
        yield url
    finally:
        subprocess.run(["wsl", "docker", "rm", "-f", "secops-opa-test"], capture_output=True)
        proc.kill()


def _docker_service(name: str, args: list[str], url: str, health: str):  # type: ignore[no-untyped-def]
    """Run a container inside WSL for the test session; yields url or skips."""
    import shutil
    import time

    import httpx

    if not shutil.which("wsl"):
        pytest.skip("no WSL; set the service env var instead")
    proc = subprocess.Popen(
        ["wsl", "docker", "run", "--rm", "--name", name, *args],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(90):
            if proc.poll() is not None:  # container exited (e.g. image unavailable)
                pytest.skip(f"{name} could not be started")
            try:
                if health == "tcp":
                    import socket

                    host, port = url.removeprefix("http://").split(":")
                    socket.create_connection((host, int(port)), timeout=1).close()
                else:
                    httpx.get(f"{url}{health}", timeout=1)
                break
            except (httpx.HTTPError, OSError):
                time.sleep(1)
        else:
            pytest.skip(f"{name} did not start")
        yield url
    finally:
        subprocess.run(["wsl", "docker", "rm", "-f", name], capture_output=True)
        proc.kill()


@pytest.fixture(scope="session")
def temporal_addr() -> Iterator[str]:
    if addr := os.environ.get("TEMPORAL_ADDRESS"):
        yield addr
        return
    yield from (
        f"{u.removeprefix('http://')}"
        for u in _docker_service(
            "secops-temporal-test",
            [
                "-p",
                "17233:7233",
                "temporalio/temporal:latest",
                "server",
                "start-dev",
                "--ip",
                "0.0.0.0",
            ],
            "http://localhost:17233",
            "tcp",
        )
    )


@pytest.fixture(scope="session")
def minio_url() -> Iterator[str]:
    if u := os.environ.get("S3_ENDPOINT"):
        yield u
        return
    yield from _docker_service(
        "secops-minio-test",
        [
            "-p",
            "19000:9000",
            "-e",
            "MINIO_ROOT_USER=minioadmin",
            "-e",
            "MINIO_ROOT_PASSWORD=minioadmin",
            "quay.io/minio/minio:latest",
            "server",
            "/data",
        ],
        "http://localhost:19000",
        "/minio/health/live",
    )
