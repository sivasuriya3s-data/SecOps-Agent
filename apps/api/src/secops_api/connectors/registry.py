"""Per-tenant connectors: what a customer can plug in, how it is stored, and how it is built.
Secrets are encrypted with SECOPS_SECRET_KEY and never returned by the API."""

import base64
import hashlib
import ipaddress
import json
import socket
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..llm.gateway import LiteLLMBackend
from ..settings import get_settings
from .opensearch import OpenSearchSiem
from .outbound import Notifier, ResponseHook
from .ticketing import JiraConnector, ServiceNowConnector
from .wazuh import WazuhEdr

F = dict[str, Any]


def _f(name: str, label: str, **kw: Any) -> F:
    return {"name": name, "label": label, "secret": False, "required": True, **kw}


URL = _f("url", "URL")
USER = _f("user", "Username")
PASSWORD = _f("password", "Password", secret=True)
TLS = _f("verify_tls", "Verify TLS certificate", required=False, type="bool", default=True)
HOOK_KEY = _f("signing_key", "Signing key (HMAC-SHA256)", secret=True)

# kind -> purpose, and the vendors that can fill it. The settings page is drawn from this.
CATALOG: dict[str, dict[str, Any]] = {
    "edr": {
        "label": "EDR / host isolation",
        "vendors": {"wazuh": {"label": "Wazuh", "fields": [URL, USER, PASSWORD, TLS]}},
    },
    "siem": {
        "label": "SIEM search",
        "vendors": {
            "opensearch": {
                "label": "OpenSearch / Elasticsearch / Wazuh indexer",
                "fields": [
                    URL,
                    USER,
                    PASSWORD,
                    TLS,
                    _f("index", "Index pattern", default="wazuh-alerts-*"),
                    _f("host_field", "Host field", default="agent.name"),
                    _f("user_field", "User field", default="data.dstuser"),
                ],
            }
        },
    },
    "response": {
        "label": "Response actions (block, revoke, patch)",
        "vendors": {
            "webhook": {"label": "Signed webhook (SOAR, firewall, IdP)", "fields": [URL, HOOK_KEY]}
        },
    },
    "ticketing": {
        "label": "Ticketing",
        "vendors": {
            "jira": {
                "label": "Jira",
                "fields": [
                    URL,
                    USER,
                    _f("token", "API token", secret=True),
                    _f("project", "Project key"),
                ],
            },
            "servicenow": {"label": "ServiceNow", "fields": [URL, USER, PASSWORD]},
        },
    },
    "model": {
        "label": "AI model",
        "vendors": {
            "anthropic": {
                "label": "Claude (Anthropic)",
                "fields": [
                    _f("api_key", "API key", secret=True),
                    _f("small", "Fast model", default="claude-haiku-5-5"),
                    _f("large", "Review model", default="claude-sonnet-5-5"),
                ],
            },
            "openai": {
                "label": "Self-hosted (vLLM, Ollama, OpenAI-compatible)",
                "fields": [
                    URL,
                    _f("api_key", "API key", secret=True, required=False),
                    _f("small", "Fast model"),
                    _f("large", "Review model"),
                ],
            },
        },
    },
    "notify": {
        "label": "Notifications",
        "vendors": {
            "slack": {
                "label": "Slack / Mattermost incoming webhook",
                "fields": [_f("webhook_url", "Webhook URL", secret=True)],
            }
        },
    },
}


def _fernet() -> Fernet:
    key = get_settings().secret_key
    if not key:
        raise ApiError(503, "secrets_disabled", "SECOPS_SECRET_KEY is not set on this server")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))


# Our own services on the compose/cluster network. A tenant must never reach them via a connector.
INTERNAL = {"postgres", "nats", "neo4j", "opa", "keycloak", "api", "web", "worker", "caddy"}


def check_url(url: str) -> None:
    """Connector URLs are tenant input, so refuse the ones that point back at this server.
    shortcut: resolved again by httpx when used, so DNS rebinding is not covered; put the api and
    worker behind an egress firewall when tenants are not trusted."""
    u = urlsplit(url)
    if u.scheme not in ("https", "http") or not u.hostname or u.username:
        raise ApiError(422, "bad_url", "Use a full http(s) URL without credentials in it")
    if u.hostname.lower().rstrip(".") in INTERNAL:
        raise ApiError(422, "bad_url", "That address is internal to this server")
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(u.hostname, u.port or 443)}
    except OSError as e:
        raise ApiError(422, "bad_url", f"Cannot resolve {u.hostname}") from e
    for a in addrs:
        ip = ipaddress.ip_address(str(a).split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ApiError(422, "bad_url", "That address is not allowed")
        if not ip.is_global and not get_settings().allow_private_connectors:
            raise ApiError(
                422,
                "bad_url",
                "Private addresses are off. Set SECOPS_ALLOW_PRIVATE_CONNECTORS=true "
                "if this server belongs to one organisation",
            )


def build(vendor: str, c: dict[str, Any]) -> Any:
    if url := c.get("url") or c.get("webhook_url"):
        check_url(url)
    if vendor in ("anthropic", "openai"):
        return LiteLLMBackend(c)
    if vendor == "wazuh":
        return WazuhEdr(c["url"], c["user"], c["password"], verify=c.get("verify_tls", True))
    if vendor == "opensearch":
        return OpenSearchSiem(c)
    if vendor == "jira":
        return JiraConnector(c["url"], c["user"], c["token"], c["project"])
    if vendor == "servicenow":
        return ServiceNowConnector(c["url"], c["user"], c["password"])
    if vendor == "webhook":
        return ResponseHook(c["url"], c["signing_key"])
    if vendor == "slack":
        return Notifier(c["webhook_url"])
    raise ApiError(422, "unknown_vendor", f"Unknown vendor {vendor}")


def _row(s: Session, kind: str) -> Any:
    return s.execute(text("SELECT * FROM connectors WHERE kind=:k"), {"k": kind}).mappings().first()


def _secrets(row: Any) -> dict[str, Any]:
    if not row or not row["secret_enc"]:
        return {}
    try:
        return json.loads(_fernet().decrypt(row["secret_enc"].encode()))  # type: ignore[no-any-return]
    except InvalidToken as e:
        raise ApiError(
            503, "secrets_unreadable", "Stored secret was encrypted with a different key"
        ) from e


def load(s: Session, kind: str) -> Any | None:
    """The tenant's live connector of this kind, or None when they have not configured one."""
    row = _row(s, kind)
    return build(row["vendor"], {**row["config"], **_secrets(row)}) if row else None


def save(
    s: Session, tid: UUID, kind: str, vendor: str, values: dict[str, Any], actor: str
) -> list[str]:
    """Validates against the catalog. A blank secret keeps the stored one, but only while the
    destination is unchanged: otherwise an admin could point a saved password at another server."""
    spec = CATALOG.get(kind, {}).get("vendors", {}).get(vendor)
    if not spec:
        raise ApiError(422, "unknown_vendor", "Unknown connector")
    fields = {f["name"]: f for f in spec["fields"]}
    if extra := set(values) - set(fields):
        raise ApiError(422, "unknown_field", f"Unknown fields: {', '.join(sorted(extra))}")
    old = _row(s, kind)
    same_target = old and old["vendor"] == vendor and old["config"].get("url") == values.get("url")
    kept = _secrets(old) if same_target else {}
    conf: dict[str, Any] = {}
    sec: dict[str, Any] = {}
    for n, f in fields.items():
        v = values.get(n)
        if v in (None, ""):
            v = kept.get(n) if f["secret"] else f.get("default")
        if f.get("type") == "bool":
            v = bool(v)
        elif v is not None and (not isinstance(v, str) or len(v) > 2000):
            raise ApiError(422, "bad_field", f"{f['label']} must be text")
        if f["required"] and v in (None, ""):
            raise ApiError(422, "missing_field", f"{f['label']} is required")
        (sec if f["secret"] else conf)[n] = v
    build(vendor, {**conf, **sec})  # rejects a bad URL before anything is stored
    s.execute(
        text(
            "INSERT INTO connectors (tenant_id,kind,vendor,config,secret_enc,updated_by) "
            "VALUES (:t,:k,:v,CAST(:c AS jsonb),:s,:a) ON CONFLICT (tenant_id,kind) DO UPDATE SET "
            "vendor=:v, config=CAST(:c AS jsonb), secret_enc=:s, updated_by=:a, updated_at=now(), "
            "last_ok=NULL, last_error=NULL, last_test_at=NULL"
        ),
        {
            "t": tid,
            "k": kind,
            "v": vendor,
            "c": json.dumps(conf),
            "s": _fernet().encrypt(json.dumps(sec).encode()).decode(),
            "a": actor,
        },
    )
    return sorted(conf)


def explain(e: Exception) -> str:
    """Safe to show a tenant: the remote status, never the remote body."""
    if isinstance(e, httpx.HTTPStatusError):
        return f"The server answered {e.response.status_code}"
    if isinstance(e, httpx.TimeoutException):
        return "The server did not answer in time"
    if isinstance(e, httpx.HTTPError):
        return f"Cannot connect ({type(e).__name__})"
    if isinstance(e, ApiError):
        return e.detail
    if isinstance(code := getattr(e, "status_code", None), int):  # model providers
        return f"The server answered {code}"
    return f"Failed ({type(e).__name__})"
