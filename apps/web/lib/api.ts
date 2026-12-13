const KC = process.env.NEXT_PUBLIC_KEYCLOAK_URL ?? "http://localhost:8180";
const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
const KEY = "secops.token";

export type Session = { token: string; user: string; roles: string[] };

function decode(token: string): Session {
  const p = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  return { token, user: p.preferred_username ?? p.sub, roles: p.roles ?? [] };
}

export function getSession(): Session | null {
  if (typeof window === "undefined") return null;
  const t = sessionStorage.getItem(KEY);
  if (!t) return null;
  try {
    const s = decode(t);
    return s;
  } catch {
    return null;
  }
}

// shortcut: dev realm uses the password grant. Production uses Keycloak authorization code + PKCE.
export async function login(username: string, password: string): Promise<Session> {
  const r = await fetch(`${KC}/realms/secops/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: "secops-web", grant_type: "password", username, password }),
  });
  if (!r.ok) throw new Error("Sign-in failed. Check your username and password.");
  const { access_token } = await r.json();
  sessionStorage.setItem(KEY, access_token);
  return decode(access_token);
}

export function logout() {
  sessionStorage.removeItem(KEY);
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const s = getSession();
  const r = await fetch(`${API}${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(s ? { Authorization: `Bearer ${s.token}` } : {}), ...init.headers },
  });
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new ApiError(r.status, body.detail ?? `Request failed (${r.status})`);
  }
  return r.json();
}

export const can = (s: Session | null, ...roles: string[]) => !!s && s.roles.some((r) => roles.includes(r));
