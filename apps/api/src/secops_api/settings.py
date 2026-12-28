from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECOPS_", env_file=".env", extra="ignore")

    # App role: no BYPASSRLS, so row-level security always applies.
    database_url: str = "postgresql+psycopg://secops_app:secops_app@localhost:5432/secops"
    oidc_issuer: str = "http://localhost:8080/realms/secops"
    oidc_jwks_url: str = "http://localhost:8080/realms/secops/protocol/openid-connect/certs"
    oidc_audience: str = "secops-api"
    opa_url: str = "http://localhost:8181"
    cors_origins: str = "http://localhost:3001"
    otlp_endpoint: str | None = None
    rate_limit_rps: float = 20.0
    rate_limit_burst: int = 60
    audit_export_key: str = ""  # HMAC key for signed audit exports; empty disables signing
    wazuh_url: str | None = None
    wazuh_user: str = ""
    wazuh_password: str = ""
    wazuh_verify_tls: bool = True
    neo4j_url: str | None = None
    neo4j_password: str | None = None
    nats_url: str | None = None
    # Encrypts connector secrets at rest. Losing it means re-entering them; empty disables saving.
    secret_key: str = ""
    # Off by default: on a shared server a tenant must not reach the operator's private network.
    allow_private_connectors: bool = False
    # Stand-in EDR, SIEM, ticketing and response tooling. Never on for a real customer.
    demo_mode: bool = False
    # Control service only (platform_app.py). The API must never be given these.
    admin_database_url: str = ""
    keycloak_url: str | None = None
    keycloak_client_secret: str = ""
    openbao_addr: str | None = None
    openbao_token: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
