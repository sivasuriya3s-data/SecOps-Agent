// Built with "" and "/auth" in production, where one host serves the app, the API and sign-in.
const KC = process.env.NEXT_PUBLIC_KEYCLOAK_URL ?? "http://localhost:8180";
export const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
// Team and Platform calls go to the control service; in production it shares the same host.
const CONTROL = process.env.NEXT_PUBLIC_CONTROL_URL ?? "http://localhost:8001";
export const DEMO = process.env.NEXT_PUBLIC_DEMO === "1";
const OIDC = `${KC}/realms/secops/protocol/openid-connect`;
const CLIENT = "secops-web";
const KEY = "secops.session";
const PKCE = "secops.pkce";

export type Session = { token: string; user: string; name: string; roles: string[]; exp: number };
type Tokens = { access_token: string; refresh_token?: string; id_token?: string };

function decode(token: string): Session {
  const bytes = Uint8Array.from(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const p = JSON.parse(new TextDecoder().decode(bytes));
  return { token, user: p.preferred_username ?? p.sub, name: p.name ?? p.preferred_username ?? "", roles: p.roles ?? [], exp: p.exp };
}

function stored(): Tokens | null {
  if (typeof window === "undefined") return null;
  try { return JSON.parse(sessionStorage.getItem(KEY) ?? "null"); } catch { return null; }
}

export function getSession(): Session | null {
  const t = stored();
  if (!t) return null;
  try {
    const s = decode(t.access_token);
    // An expired token is still a session while it can be refreshed.
    return s.exp * 1000 > Date.now() || t.refresh_token ? s : null;
  } catch { return null; }
}

async function tokenRequest(body: Record<string, string>): Promise<Session> {
  const r = await fetch(`${OIDC}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT, ...body }),
  });
  if (!r.ok) throw new Error("Sign-in failed. Check your username and password.");
  const t: Tokens = await r.json();
  sessionStorage.setItem(KEY, JSON.stringify({ access_token: t.access_token, refresh_token: t.refresh_token, id_token: t.id_token }));
  return decode(t.access_token);
}

/** Demo realm only: the production client has the password grant turned off. */
export const demoLogin = (username: string, password: string) =>
  tokenRequest({ grant_type: "password", scope: "openid", username, password });

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const redirectUri = () => `${window.location.origin}/login/callback`;

/** Authorization code with PKCE: the password is only ever typed on the identity provider's page. */
export async function startLogin(): Promise<void> {
  const verifier = b64(crypto.getRandomValues(new Uint8Array(48)));
  const state = b64(crypto.getRandomValues(new Uint8Array(16)));
  const challenge = b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  sessionStorage.setItem(PKCE, JSON.stringify({ verifier, state }));
  window.location.assign(`${OIDC}/auth?${new URLSearchParams({
    client_id: CLIENT, response_type: "code", scope: "openid", redirect_uri: redirectUri(),
    state, code_challenge: challenge, code_challenge_method: "S256",
  })}`);
}

export async function finishLogin(): Promise<void> {
  const q = new URLSearchParams(window.location.search);
  const saved = JSON.parse(sessionStorage.getItem(PKCE) ?? "null");
  sessionStorage.removeItem(PKCE);
  const code = q.get("code");
  if (!code || !saved || q.get("state") !== saved.state) throw new Error("This sign-in link has expired. Please sign in again.");
  await tokenRequest({ grant_type: "authorization_code", code, redirect_uri: redirectUri(), code_verifier: saved.verifier });
}

let refreshing: Promise<Session> | null = null;
async function freshToken(): Promise<string | null> {
  const t = stored();
  if (!t) return null;
  if (decode(t.access_token).exp * 1000 > Date.now() + 20_000) return t.access_token;
  if (!t.refresh_token) return t.access_token;
  // One refresh at a time: the provider rotates refresh tokens, so a second call would fail.
  refreshing ??= tokenRequest({ grant_type: "refresh_token", refresh_token: t.refresh_token }).finally(() => { refreshing = null; });
  return (await refreshing).token;
}

/** Ends the session here and at the identity provider, then lands on the sign-in page. */
export function logout() {
  const id = stored()?.id_token;
  sessionStorage.removeItem(KEY);
  const home = `${window.location.origin}/login`;
  window.location.assign(id
    ? `${OIDC}/logout?${new URLSearchParams({ id_token_hint: id, post_logout_redirect_uri: home })}` : home);
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function expired(): never {
  sessionStorage.removeItem(KEY);
  window.location.assign("/login");
  throw new ApiError(401, "Your session has ended. Please sign in again.");
}

async function call(path: string, init: RequestInit = {}): Promise<Response> {
  let token: string | null;
  try { token = await freshToken(); } catch { return expired(); }
  let r: Response;
  try {
    r = await fetch(`${/^\/api\/(team|platform)/.test(path) ? CONTROL : API}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...init.headers },
    });
  } catch { throw new ApiError(0, "Cannot reach the server. Check your connection and try again."); }
  if (r.status === 401) return expired();
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    const first = body.errors?.[0];
    const where = first?.loc?.filter((x: unknown) => x !== "body").join(".");
    throw new ApiError(r.status, first ? `${where}: ${first.msg}` : body.detail ?? `Request failed (${r.status})`);
  }
  return r;
}

export const api = async <T,>(path: string, init?: RequestInit): Promise<T> => (await call(path, init)).json();

/** Fetches with the session, then hands the file to the browser. */
export async function download(path: string, name: string): Promise<void> {
  const url = URL.createObjectURL(await (await call(path)).blob());
  Object.assign(document.createElement("a"), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const post = <T,>(path: string, body?: unknown) =>
  api<T>(path, { method: "POST", ...(body === undefined ? {} : { body: JSON.stringify(body) }) });

export const can = (s: Session | null, ...roles: string[]) => !!s && s.roles.some((r) => roles.includes(r));
