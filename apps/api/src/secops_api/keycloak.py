"""The few Keycloak admin calls the product needs. Every call that touches a user goes through
get(), which refuses users of another tenant: the service account itself can see everyone."""

import secrets
import time
from typing import Any
from uuid import UUID

import httpx

from .errors import ApiError

TENANT_ROLES = ("admin", "analyst", "approver", "auditor", "read-only")
PLATFORM_ROLE = "platform-admin"


class Keycloak:
    def __init__(self, base: str, secret: str, client: httpx.Client | None = None) -> None:
        self.base, self.secret = base.rstrip("/"), secret
        self.c = client or httpx.Client(timeout=15)
        self._tok: tuple[str, float] = ("", 0.0)

    def _token(self) -> str:
        if time.monotonic() > self._tok[1]:
            r = self.c.post(
                f"{self.base}/realms/secops/protocol/openid-connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": "secops-admin",
                    "client_secret": self.secret,
                },
            )
            r.raise_for_status()
            d = r.json()
            self._tok = (d["access_token"], time.monotonic() + d["expires_in"] - 15)
        return self._tok[0]

    def _req(self, method: str, path: str, **kw: Any) -> Any:
        try:
            r = self.c.request(
                method,
                f"{self.base}/admin/realms/secops{path}",
                headers={"Authorization": f"Bearer {self._token()}"},
                **kw,
            )
        except httpx.HTTPError as e:
            raise ApiError(503, "identity_unavailable", "The sign-in service is down") from e
        if r.status_code == 409:
            raise ApiError(409, "user_exists", "That user name or email is already in use")
        if r.status_code == 404:
            raise ApiError(404, "not_found", "User not found")
        if r.status_code == 400:
            msg = (r.json() or {}).get("errorMessage", "") if r.content else ""
            raise ApiError(422, "bad_user", msg or "The sign-in service refused those details")
        r.raise_for_status()
        return r.json() if r.content else None

    def _role_map(self) -> dict[str, set[str]]:
        """user id -> realm roles we care about; one call per role instead of one per user."""
        out: dict[str, set[str]] = {}
        for role in (*TENANT_ROLES, PLATFORM_ROLE):
            for u in self._req("GET", f"/roles/{role}/users", params={"max": 5000}):
                out.setdefault(u["id"], set()).add(role)
        return out

    @staticmethod
    def _tenant(u: dict[str, Any]) -> str | None:
        v = (u.get("attributes") or {}).get("tenant_id") or [None]
        return str(v[0]) if v[0] else None

    def users(self, tid: UUID) -> list[dict[str, Any]]:
        found = self._req(
            "GET",
            "/users",
            params={"q": f"tenant_id:{tid}", "max": 1000, "briefRepresentation": "false"},
        )
        roles = self._role_map()
        return [
            {
                "id": u["id"],
                "username": u["username"],
                "email": u.get("email", ""),
                "name": " ".join(filter(None, (u.get("firstName"), u.get("lastName")))),
                "enabled": u["enabled"],
                "mfa": bool(u.get("totp")),
                "pending": bool(u.get("requiredActions")),
                "roles": [r for r in TENANT_ROLES if r in roles.get(u["id"], set())],
                "operator": PLATFORM_ROLE in roles.get(u["id"], set()),
            }
            for u in found
            if self._tenant(u) == str(tid)  # the search is a filter, not a guarantee
        ]

    def get(self, uid: UUID, tid: UUID) -> dict[str, Any]:
        u: dict[str, Any] = self._req("GET", f"/users/{uid}")
        if self._tenant(u) != str(tid):
            raise ApiError(404, "not_found", "User not found")
        held = {r["name"] for r in self._req("GET", f"/users/{uid}/role-mappings/realm") or []}
        if PLATFORM_ROLE in held:
            raise ApiError(403, "forbidden", "A platform operator is managed on the server")
        u["_roles"] = held & set(TENANT_ROLES)
        return u

    def create(
        self, tid: UUID, username: str, email: str, first: str, last: str, roles: list[str]
    ) -> tuple[str, str]:
        """Returns (user id, temporary password). First sign-in sets a password and MFA."""
        pw = temp_password()
        self._req(
            "POST",
            "/users",
            json={
                "username": username,
                "email": email,
                "emailVerified": True,
                "firstName": first,
                "lastName": last,
                "enabled": True,
                "attributes": {"tenant_id": [str(tid)]},
                "requiredActions": ["CONFIGURE_TOTP"],
                "credentials": [{"type": "password", "value": pw, "temporary": True}],
            },
        )
        uid = self._req("GET", "/users", params={"username": username, "exact": "true"})[0]["id"]
        try:
            self.set_roles(UUID(uid), set(), set(roles))
        except Exception:
            self.delete(uid)  # never leave a half-made account behind
            raise
        return uid, pw

    def delete(self, uid: str) -> None:
        self._req("DELETE", f"/users/{uid}")

    def set_roles(self, uid: UUID, have: set[str], want: set[str]) -> None:
        if not want <= set(TENANT_ROLES):
            raise ApiError(422, "bad_role", "Unknown role")
        for method, names in (("POST", want - have), ("DELETE", have - want)):
            if names:
                reps = [self._req("GET", f"/roles/{n}") for n in sorted(names)]
                body = [{"id": r["id"], "name": r["name"]} for r in reps]
                self._req(method, f"/users/{uid}/role-mappings/realm", json=body)

    def set_enabled(self, u: dict[str, Any], on: bool) -> None:
        body = {k: v for k, v in u.items() if k != "_roles"} | {"enabled": on}
        self._req("PUT", f"/users/{u['id']}", json=body)
        if not on:
            self._req("POST", f"/users/{u['id']}/logout")

    def reset_password(self, uid: UUID) -> str:
        pw = temp_password()
        self._req(
            "PUT",
            f"/users/{uid}/reset-password",
            json={"type": "password", "value": pw, "temporary": True},
        )
        self._req("POST", f"/users/{uid}/logout")
        return pw

    def reset_mfa(self, u: dict[str, Any]) -> None:
        for c in self._req("GET", f"/users/{u['id']}/credentials") or []:
            if c["type"] == "otp":
                self._req("DELETE", f"/users/{u['id']}/credentials/{c['id']}")
        body = {k: v for k, v in u.items() if k != "_roles"}
        body["requiredActions"] = sorted({*(u.get("requiredActions") or []), "CONFIGURE_TOTP"})
        self._req("PUT", f"/users/{u['id']}", json=body)
        self._req("POST", f"/users/{u['id']}/logout")


def temp_password() -> str:
    return "-".join(secrets.token_hex(3) for _ in range(4))
