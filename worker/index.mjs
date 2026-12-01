import { DurableObject } from "cloudflare:workers";
import adminPanelHtml from "./admin-panel.html";

const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const SESSION_TTL_SEC = 4 * 60 * 60;
const SESSION_COOKIE_NAME = "wadg_admin_sess";
const MAX_LOGIN_BODY_BYTES = 2048;
const MAX_ACTION_BODY_BYTES = 32768;
const STORE_DO_NAME = "store:global";

const ALLOWED_ADMIN_ACTIONS = new Set([
  "save_prices",
  "delete_product",
  "add_product",
  "reset_defaults",
  "save_gas",
  "test_gas",
  "save_telegram",
  "test_telegram",
  "save_whatsapp",
  "save_gemini",
  "test_gemini",
  "toggle_festive",
  "publish_festive",
  "save_github_token",
  "test_github_token",
  "sync_github",
  "media_update",
  "media_reset",
  "export_html",
]);

const NO_STORE_HEADERS = {
  "Cache-Control": "no-store, no-cache, must-revalidate",
  "Pragma": "no-cache",
  "X-Content-Type-Options": "nosniff",
};

/**
 * Strongly-consistent Durable Object backed by SQLite.
 * Per-IP instances enforce the 5-failure / 15-minute auth lockout, while the
 * global store instance tracks authorized admin state & audit logs.
 */
export class AdminRateLimiter extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS auth_rl (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          attempts INTEGER NOT NULL DEFAULT 0,
          locked_until INTEGER NOT NULL DEFAULT 0
        );
        INSERT OR IGNORE INTO auth_rl (id, attempts, locked_until) VALUES (1, 0, 0);
        CREATE TABLE IF NOT EXISTS admin_state (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS admin_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          action TEXT NOT NULL,
          summary TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
      `);
    });
  }

  #readState() {
    return this.ctx.storage.sql
      .exec("SELECT attempts, locked_until FROM auth_rl WHERE id = 1")
      .one();
  }

  #writeState(attempts, lockedUntil) {
    this.ctx.storage.sql.exec(
      "UPDATE auth_rl SET attempts = ?, locked_until = ? WHERE id = 1",
      attempts,
      lockedUntil
    );
  }

  async checkLock() {
    const now = Date.now();
    const row = this.#readState();
    if (row.locked_until > now) {
      return {
        locked: true,
        retryAfterSeconds: Math.max(1, Math.ceil((row.locked_until - now) / 1000)),
        remainingAttempts: 0,
      };
    }
    if (row.locked_until > 0) {
      this.#writeState(0, 0);
      return { locked: false, remainingAttempts: MAX_ATTEMPTS };
    }
    return {
      locked: false,
      remainingAttempts: Math.max(0, MAX_ATTEMPTS - row.attempts),
    };
  }

  async recordFailure() {
    const now = Date.now();
    const row = this.#readState();
    if (row.locked_until > now) {
      return {
        locked: true,
        retryAfterSeconds: Math.max(1, Math.ceil((row.locked_until - now) / 1000)),
        remainingAttempts: 0,
      };
    }

    const baseAttempts = row.locked_until > 0 ? 0 : row.attempts;
    const nextAttempts = baseAttempts + 1;
    if (nextAttempts >= MAX_ATTEMPTS) {
      const lockedUntil = now + LOCKOUT_MS;
      this.#writeState(0, lockedUntil);
      return {
        locked: true,
        retryAfterSeconds: Math.ceil(LOCKOUT_MS / 1000),
        remainingAttempts: 0,
      };
    }

    this.#writeState(nextAttempts, 0);
    return {
      locked: false,
      remainingAttempts: MAX_ATTEMPTS - nextAttempts,
    };
  }

  async reset() {
    this.#writeState(0, 0);
  }

  async getAdminState() {
    const stateRows = this.ctx.storage.sql
      .exec("SELECT key, value, updated_at FROM admin_state")
      .toArray();
    const auditRows = this.ctx.storage.sql
      .exec("SELECT action, summary, created_at FROM admin_audit ORDER BY id DESC LIMIT 20")
      .toArray();

    const state = {};
    for (const row of stateRows) {
      try {
        state[row.key] = JSON.parse(row.value);
      } catch {
        state[row.key] = row.value;
      }
    }
    return { state, recentAudit: auditRows };
  }

  async recordAdminAction(action, statePatch = null) {
    const now = Date.now();
    let summary = "";

    if (statePatch && typeof statePatch === "object" && !Array.isArray(statePatch)) {
      for (const [k, v] of Object.entries(statePatch)) {
        if (typeof k !== "string" || k.length === 0 || k.length > 64) continue;
        const encoded = JSON.stringify(v);
        if (encoded && encoded.length <= 16384) {
          this.ctx.storage.sql.exec(
            `INSERT INTO admin_state (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
            k,
            encoded,
            now
          );
        }
      }
      summary = Object.keys(statePatch).slice(0, 6).join(",");
    }

    this.ctx.storage.sql.exec(
      "INSERT INTO admin_audit (action, summary, created_at) VALUES (?, ?, ?)",
      action,
      summary,
      now
    );
    this.ctx.storage.sql.exec(
      "DELETE FROM admin_audit WHERE id NOT IN (SELECT id FROM admin_audit ORDER BY id DESC LIMIT 100)"
    );
    return { recordedAt: now };
  }
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return Response.json(body, {
    status,
    headers: {
      ...NO_STORE_HEADERS,
      ...extraHeaders,
    },
  });
}

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function timingSafeEqualStrings(provided, expected) {
  const encoder = new TextEncoder();
  const [providedHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(providedHash, expectedHash);
}

async function getClientRateLimitKey(request) {
  const rawIp =
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "unknown";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`wadg-rl:${rawIp}`));
  return toBase64Url(new Uint8Array(digest));
}

async function importSessionKey(secret, usages) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    usages
  );
}

async function createSessionToken(secret) {
  const payload = {
    exp: Date.now() + SESSION_TTL_SEC * 1000,
    nonce: crypto.randomUUID(),
  };
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await importSessionKey(secret, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payloadB64));
  return `${payloadB64}.${toBase64Url(new Uint8Array(sig))}`;
}

async function verifySessionToken(token, secret) {
  if (!token || !secret || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  try {
    const key = await importSessionKey(secret, ["verify"]);
    const sigBytes = fromBase64Url(sigB64);
    const validSig = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes,
      new TextEncoder().encode(payloadB64)
    );
    if (!validSig) return null;

    const payloadJson = new TextDecoder().decode(fromBase64Url(payloadB64));
    const payload = JSON.parse(payloadJson);
    if (typeof payload?.exp !== "number" || payload.exp <= Date.now()) return null;
    return { expiresAt: payload.exp };
  } catch {
    return null;
  }
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie");
  if (!cookieHeader) return "";
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return part.slice(idx + 1).trim();
  }
  return "";
}

function buildSessionCookie(value, maxAgeSeconds) {
  return `${SESSION_COOKIE_NAME}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

function isSameOriginRequest(request, url) {
  const secFetchSite = request.headers.get("Sec-Fetch-Site");
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  const origin = request.headers.get("Origin");
  if (origin) {
    try {
      if (new URL(origin).origin !== url.origin) return false;
    } catch {
      return false;
    }
  }
  return true;
}

async function requireAdminSession(request, env) {
  if (!env.ADMIN_SESSION_SECRET) {
    return { errorResponse: jsonResponse({ ok: false, error: "server_misconfigured" }, 500) };
  }
  const token = getCookie(request, SESSION_COOKIE_NAME);
  const session = await verifySessionToken(token, env.ADMIN_SESSION_SECRET);
  if (!session) {
    return { errorResponse: jsonResponse({ ok: false, error: "unauthorized" }, 401) };
  }
  return { session };
}

async function handleAdminLogin(request, env) {
  if (!env.ADMIN_CODE || !env.ADMIN_SESSION_SECRET) {
    console.error(JSON.stringify({ message: "missing required admin secrets" }));
    return jsonResponse({ ok: false, error: "server_misconfigured" }, 500);
  }

  const rlKey = await getClientRateLimitKey(request);
  const limiter = env.ADMIN_RL.getByName(rlKey);
  const lockState = await limiter.checkLock();
  if (lockState.locked) {
    return jsonResponse(
      { ok: false, error: "locked", retryAfterSeconds: lockState.retryAfterSeconds },
      429,
      { "Retry-After": String(lockState.retryAfterSeconds) }
    );
  }

  const rawBody = await request.text();
  if (rawBody.length > MAX_LOGIN_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "payload_too_large" }, 413);
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const submitted = typeof parsed?.code === "string" ? parsed.code.trim() : "";
  const isValid =
    submitted.length > 0 && (await timingSafeEqualStrings(submitted, env.ADMIN_CODE));

  if (!isValid) {
    const failState = await limiter.recordFailure();
    console.log(
      JSON.stringify({
        event: "admin_login_failed",
        locked: failState.locked,
        remainingAttempts: failState.remainingAttempts,
      })
    );
    if (failState.locked) {
      return jsonResponse(
        { ok: false, error: "locked", retryAfterSeconds: failState.retryAfterSeconds },
        429,
        { "Retry-After": String(failState.retryAfterSeconds) }
      );
    }
    return jsonResponse(
      {
        ok: false,
        error: "invalid_code",
        remainingAttempts: failState.remainingAttempts,
      },
      401
    );
  }

  await limiter.reset();
  const sessionToken = await createSessionToken(env.ADMIN_SESSION_SECRET);
  console.log(JSON.stringify({ event: "admin_login_success" }));
  return jsonResponse(
    { ok: true },
    200,
    { "Set-Cookie": buildSessionCookie(sessionToken, SESSION_TTL_SEC) }
  );
}

async function handleAdminWriteAction(request, env, defaultAction = null) {
  const rawBody = await request.text();
  if (rawBody.length > MAX_ACTION_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "payload_too_large" }, 413);
  }

  let parsed = {};
  if (rawBody.trim().length > 0) {
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return jsonResponse({ ok: false, error: "invalid_json" }, 400);
    }
  }

  const action =
    typeof parsed?.action === "string" && parsed.action.trim()
      ? parsed.action.trim()
      : defaultAction;

  if (!action || !ALLOWED_ADMIN_ACTIONS.has(action)) {
    return jsonResponse({ ok: false, error: "invalid_action" }, 400);
  }

  const store = env.ADMIN_RL.getByName(STORE_DO_NAME);
  const statePatch =
    parsed?.statePatch && typeof parsed.statePatch === "object" ? parsed.statePatch : null;
  const result = await store.recordAdminAction(action, statePatch);

  console.log(JSON.stringify({ event: "admin_write_authorized", action }));
  return jsonResponse({ ok: true, authorized: true, action, recordedAt: result.recordedAt }, 200);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);

      if (url.pathname.startsWith("/api/admin")) {
        if (request.method !== "GET" && request.method !== "HEAD" && !isSameOriginRequest(request, url)) {
          return jsonResponse({ ok: false, error: "forbidden_origin" }, 403);
        }

        // Pre-auth login & logout endpoints
        if (url.pathname === "/api/admin/login") {
          if (request.method !== "POST") {
            return jsonResponse({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
          }
          return await handleAdminLogin(request, env);
        }

        if (url.pathname === "/api/admin/logout") {
          if (request.method !== "POST") {
            return jsonResponse({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
          }
          return jsonResponse(
            { ok: true },
            200,
            { "Set-Cookie": buildSessionCookie("", 0) }
          );
        }

        // Mandatory Worker session check for EVERY admin read & write request
        const auth = await requireAdminSession(request, env);
        if (auth.errorResponse) {
          return auth.errorResponse;
        }

        if (url.pathname === "/api/admin/session") {
          if (request.method !== "GET") {
            return jsonResponse({ ok: false, error: "method_not_allowed" }, 405, { Allow: "GET" });
          }
          return jsonResponse({ ok: true, authenticated: true, expiresAt: auth.session.expiresAt }, 200);
        }

        if (url.pathname === "/api/admin/dashboard") {
          if (request.method !== "GET") {
            return jsonResponse({ ok: false, error: "method_not_allowed" }, 405, { Allow: "GET" });
          }
          return jsonResponse({ ok: true, html: adminPanelHtml, expiresAt: auth.session.expiresAt }, 200);
        }

        if (url.pathname === "/api/admin/state") {
          if (request.method === "GET") {
            const store = env.ADMIN_RL.getByName(STORE_DO_NAME);
            const data = await store.getAdminState();
            return jsonResponse({ ok: true, ...data }, 200);
          }
          if (request.method === "POST" || request.method === "PUT") {
            return await handleAdminWriteAction(request, env, "save_prices");
          }
          return jsonResponse({ ok: false, error: "method_not_allowed" }, 405, { Allow: "GET, POST, PUT" });
        }

        if (url.pathname === "/api/admin/action") {
          if (request.method !== "POST") {
            return jsonResponse({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST" });
          }
          return await handleAdminWriteAction(request, env);
        }

        return jsonResponse({ ok: false, error: "not_found" }, 404);
      }

      if (url.pathname.startsWith("/api/")) {
        return jsonResponse({ ok: false, error: "not_found" }, 404);
      }

      return env.ASSETS.fetch(request);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          error: message,
          path: new URL(request.url).pathname,
        })
      );
      return jsonResponse({ ok: false, error: "internal_error" }, 500);
    }
  },
};
