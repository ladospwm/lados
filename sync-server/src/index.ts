// Lados Sync — minimal, zero-knowledge sync API.
//
// The server stores an OPAQUE, encrypted copy of each vault and never sees
// plaintext. It authenticates accounts and tracks versions for optimistic
// concurrency. All merging happens on the client (see docs/SYNC.md in the app repo).
//
// SPDX-License-Identifier: AGPL-3.0-only

import init, {
  create_registration_response,
  finish_login,
  is_valid_registration_record,
  start_login,
} from "../opaque-wasm/pkg/lados_opaque.js";
import wasmModule from "../opaque-wasm/pkg/lados_opaque_bg.wasm";

export interface Env {
  DB: D1Database;
  BLOBS: R2Bucket;
  TOKEN_TTL_SECONDS: string;
  /** OPAQUE server setup (OPRF seed + key pair). A secret; its leak enables offline guessing. */
  OPAQUE_SERVER_SETUP: string;
  /** Billing (Paddle). Absent until configured, which keeps the whole flow inert. See docs/BILLING.md. */
  PADDLE_API_KEY?: string;
  PADDLE_WEBHOOK_SECRET?: string;
  PADDLE_PRICE_ID?: string;
  /** Optional admin token; enables the /admin/comp routes (free access for family, friends…). */
  ADMIN_TOKEN?: string;
}

// The OPAQUE WASM is imported as a module (compiled at deploy time) and instantiated once.
await init({ module_or_path: wasmModule });

const enc = new TextEncoder();

/// Total encrypted storage an account may hold (all its vaults). A password vault is a few
/// hundred KB, so this is very generous while still bounding abuse.
const ACCOUNT_QUOTA_BYTES = 100 * 1024 * 1024;

/// How recently the caller must have signed in for an irreversible account deletion. The app
/// re-authenticates with a fresh OPAQUE login right before deleting, so this window only has to
/// cover that one round trip (the red-team report, M7/S-01).
const REAUTH_WINDOW_MS = 2 * 60 * 1000;

function bearerToken(request: Request): string | null {
  const match = (request.headers.get("authorization") || "").match(/^Bearer\s+(.+)$/i);
  return match ? match[1] : null;
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json",
      // The API is never framed or content-sniffed, its answers must not be cached, and it is only
      // ever reached over HTTPS (the red-team report, S-12).
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "cache-control": "no-store",
      "strict-transport-security": "max-age=31536000; includeSubDomains",
    },
  });
}

function toHex(bytes: ArrayBuffer): string {
  let out = "";
  for (const byte of new Uint8Array(bytes)) out += byte.toString(16).padStart(2, "0");
  return out;
}

function randomHex(byteLength: number): string {
  return toHex(crypto.getRandomValues(new Uint8Array(byteLength)).buffer);
}

async function sha256Hex(value: string): Promise<string> {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(value)));
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

interface AccountRow {
  id: string;
  email: string;
  plan: string;
  plan_valid_until: number | null;
  billing_subscription_id: string | null;
  password_changed_at: number | null;
  /** When the session that authenticated this call expires; used to tell a fresh sign-in (M7). */
  session_expires_at: number | null;
}

/// Creates a fresh session token for an account and returns it.
async function startSession(env: Env, accountId: string): Promise<string> {
  const token = randomHex(32);
  const tokenHash = await sha256Hex(token);
  const ttl = Number(env.TOKEN_TTL_SECONDS || "2592000");
  const expiresAt = Date.now() + ttl * 1000;
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, ?)",
  )
    .bind(tokenHash, accountId, expiresAt)
    .run();
  return token;
}

async function authenticate(env: Env, request: Request): Promise<AccountRow | null> {
  const token = bearerToken(request);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT a.id AS id, a.email AS email, a.plan AS plan, a.plan_valid_until AS plan_valid_until, a.billing_subscription_id AS billing_subscription_id, a.password_changed_at AS password_changed_at, s.expires_at AS session_expires_at
       FROM sessions s JOIN accounts a ON a.id = s.account_id
      WHERE s.token_hash = ? AND s.expires_at > ?`,
  )
    .bind(tokenHash, Date.now())
    .first<AccountRow>();
  return row ?? null;
}

async function readJson<T>(request: Request): Promise<T | null> {
  try {
    return (await request.json()) as T;
  } catch {
    return null;
  }
}

/// A string field, or `null` when it is missing or not a string. Guards every handler against a
/// wrong JSON type (a number where a string is expected used to crash and leak a 500) — the
/// red-team report, S-04.
function str(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

// ----- Handlers -----

function clientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") || "unknown";
}

/// Increments a fixed-window counter and returns false once the limit is reached. Best-effort
/// (a lost race can let one extra request through), which is fine for abuse throttling.
async function allow(env: Env, bucket: string, limit: number, windowSeconds: number): Promise<boolean> {
  const now = Date.now();
  const resetAt = now + windowSeconds * 1000;
  const row = await env.DB.prepare("SELECT count, reset_at FROM rate_limits WHERE bucket = ?")
    .bind(bucket)
    .first<{ count: number; reset_at: number }>();
  if (!row || row.reset_at <= now) {
    await env.DB.prepare(
      "INSERT INTO rate_limits (bucket, count, reset_at) VALUES (?, 1, ?) ON CONFLICT(bucket) DO UPDATE SET count = 1, reset_at = ?",
    )
      .bind(bucket, resetAt, resetAt)
      .run();
    // Cheap opportunistic cleanup of expired buckets.
    if (Math.random() < 0.02) {
      await env.DB.prepare("DELETE FROM rate_limits WHERE reset_at <= ?").bind(now).run();
    }
    return true;
  }
  if (row.count >= limit) return false;
  await env.DB.prepare("UPDATE rate_limits SET count = count + 1 WHERE bucket = ?").bind(bucket).run();
  return true;
}

// ----- Two-step verification (TOTP) -----
//
// Mandatory (see docs/SYNC-2FA.md): the server never starts a session at login
// until a code is verified. A short-lived ticket carries "the password was
// verified" between steps.

/// How long a 2FA step (and a pending enrolment) may take.
const TICKET_TTL_MS = 10 * 60 * 1000;
const TOTP_STEP_SECONDS = 30;

function base32Decode(input: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of input.toUpperCase().replace(/[^A-Z2-7]/g, "")) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function base32Encode(bytes: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

/// HMAC-SHA1 TOTP (RFC 6238): the interoperable default every authenticator app speaks.
async function totpFor(secret: string, step: number): Promise<string> {
  const key = await crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: "SHA-1" }, false, [
    "sign",
  ]);
  const counter = new Uint8Array(8);
  const view = new DataView(counter.buffer);
  view.setUint32(0, Math.floor(step / 0x100000000));
  view.setUint32(4, step >>> 0);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = mac[mac.length - 1] & 0x0f;
  const binary = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return (binary % 1_000_000).toString().padStart(6, "0");
}

/// Verifies a code within ±1 step and returns the accepted step (used as an
/// anti-replay marker), or null. `lastStep` is the highest step already used.
async function verifyTotpCode(secret: string, code: string, lastStep: number | null): Promise<number | null> {
  const trimmed = code.replace(/\s/g, "");
  if (!/^\d{6}$/.test(trimmed)) return null;
  const current = Math.floor(Date.now() / 1000 / TOTP_STEP_SECONDS);
  for (const step of [current - 1, current, current + 1]) {
    if (lastStep !== null && step <= lastStep) continue;
    if (timingSafeEqual(await totpFor(secret, step), trimmed)) return step;
  }
  return null;
}

async function startTicket(env: Env, accountId: string, purpose: "totp" | "enroll"): Promise<string> {
  const id = randomHex(24);
  await env.DB.prepare("INSERT INTO auth_tickets (id, account_id, purpose, expires_at) VALUES (?, ?, ?, ?)")
    .bind(id, accountId, purpose, Date.now() + TICKET_TTL_MS)
    .run();
  if (Math.random() < 0.05) {
    await env.DB.prepare("DELETE FROM auth_tickets WHERE expires_at <= ?").bind(Date.now()).run();
  }
  return id;
}

/// The account a ticket belongs to, when it is valid for that purpose.
async function ticketAccount(env: Env, id: string, purpose: "totp" | "enroll"): Promise<string | null> {
  const row = await env.DB.prepare("SELECT account_id, purpose, expires_at FROM auth_tickets WHERE id = ?")
    .bind(id)
    .first<{ account_id: string; purpose: string; expires_at: number }>();
  if (!row || row.expires_at <= Date.now() || row.purpose !== purpose) return null;
  return row.account_id;
}

async function issueBackupCodes(env: Env, accountId: string): Promise<string[]> {
  await env.DB.prepare("DELETE FROM backup_codes WHERE account_id = ?").bind(accountId).run();
  const codes: string[] = [];
  for (let i = 0; i < 10; i++) {
    const raw = randomHex(5); // 10 hex chars, shown as two groups
    const code = `${raw.slice(0, 5)}-${raw.slice(5)}`;
    await env.DB.prepare("INSERT INTO backup_codes (account_id, code_hash, used_at) VALUES (?, ?, NULL)")
      .bind(accountId, await sha256Hex(code.toLowerCase()))
      .run();
    codes.push(code);
  }
  return codes;
}

async function sessionAndPlan(env: Env, accountId: string): Promise<{ token: string; plan: string }> {
  const plan =
    (await env.DB.prepare("SELECT plan FROM accounts WHERE id = ?").bind(accountId).first<{ plan: string }>())?.plan ??
    "active";
  const token = await startSession(env, accountId);
  return { token, plan };
}

// ----- OPAQUE auth (the server never sees a password-equivalent) -----

/// How long an in-flight login may take before its state is discarded.
const LOGIN_TTL_MS = 2 * 60 * 1000;

/// Registration, step 1: the server's OPRF response to the client's request.
async function opaqueRegisterStart(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ email?: unknown; registrationRequest?: unknown }>(request);
  const email = str(body?.email)?.trim().toLowerCase();
  const registrationRequest = str(body?.registrationRequest);
  if (!email || !email.includes("@") || !registrationRequest) {
    return json({ error: "invalid_request" }, 400);
  }
  if (!(await allow(env, `reg:ip:${clientIp(request)}`, 30, 900))) return json({ error: "rate_limited" }, 429);

  const existing = await env.DB.prepare("SELECT id FROM accounts WHERE email = ?").bind(email).first();
  if (existing) return json({ error: "email_taken" }, 409);

  try {
    const registrationResponse = create_registration_response(env.OPAQUE_SERVER_SETUP, email, registrationRequest);
    return json({ registrationResponse });
  } catch {
    // A malformed handshake is bad input, not a server fault.
    return json({ error: "invalid_request" }, 400);
  }
}

/// Registration, step 2: store the registration record and start a session.
async function opaqueRegisterFinish(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ email?: unknown; registrationRecord?: unknown }>(request);
  const email = str(body?.email)?.trim().toLowerCase();
  const registrationRecord = str(body?.registrationRecord);
  if (!email || !email.includes("@") || !registrationRecord) {
    return json({ error: "invalid_request" }, 400);
  }
  // Refuse a record that is not a real OPAQUE registration: storing garbage created an account
  // nobody could ever sign in to or delete, blocking that email for good (the report, R4-N3).
  if (!is_valid_registration_record(registrationRecord)) {
    return json({ error: "invalid_request" }, 400);
  }
  if (!(await allow(env, `regfinish:ip:${clientIp(request)}`, 30, 900))) return json({ error: "rate_limited" }, 429);
  const existing = await env.DB.prepare("SELECT id FROM accounts WHERE email = ?").bind(email).first();
  if (existing) return json({ error: "email_taken" }, 409);

  const id = crypto.randomUUID();
  const start = await initialPlan(env, email);
  // Remember when the trial began. `plan` only ever holds the *current* state, so without this
  // there is no way to answer "of the accounts that trialled, how many paid?" — which is the one
  // number that can tell us whether the price is working.
  const trialStartedAt = start.plan === "trialing" ? Date.now() : null;
  await env.DB.prepare(
    "INSERT INTO accounts (id, email, salt, verifier, scheme, opaque_record, plan, plan_valid_until, trial_used_at, created_at) VALUES (?, ?, '', '', 'opaque', ?, ?, ?, ?, ?)",
  )
    .bind(id, email, registrationRecord, start.plan, start.validUntil, trialStartedAt, Date.now())
    .run();
  // 2FA is mandatory: a new account must set it up before it gets a session.
  return json({ enrollRequired: true, ticket: await startTicket(env, id, "enroll"), plan: start.plan });
}

/// Login, step 1: the server response plus a short-lived id holding its handshake state.
async function opaqueLoginStart(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ email?: unknown; startLoginRequest?: unknown }>(request);
  const email = str(body?.email)?.trim().toLowerCase();
  const startLoginRequest = str(body?.startLoginRequest);
  if (!email || !startLoginRequest) return json({ error: "invalid_request" }, 400);
  if (!(await allow(env, `login:ip:${clientIp(request)}`, 100, 900))) return json({ error: "rate_limited" }, 429);
  if (!(await allow(env, `login:email:${email}`, 20, 900))) return json({ error: "rate_limited" }, 429);

  const account = await env.DB.prepare("SELECT id, opaque_record FROM accounts WHERE email = ?")
    .bind(email)
    .first<{ id: string; opaque_record: string | null }>();

  // No record -> a dummy response, so we do not reveal whether the email is registered.
  const seed = crypto.getRandomValues(new Uint8Array(32));
  let result: { serverLoginState: string; loginResponse: string };
  try {
    result = JSON.parse(
      start_login(env.OPAQUE_SERVER_SETUP, account?.opaque_record ?? null, startLoginRequest, email, seed),
    ) as { serverLoginState: string; loginResponse: string };
  } catch {
    return json({ error: "invalid_request" }, 400);
  }

  const loginId = randomHex(16);
  await env.DB.prepare("INSERT INTO logins (id, account_id, server_state, expires_at) VALUES (?, ?, ?, ?)")
    .bind(loginId, account?.id ?? null, result.serverLoginState, Date.now() + LOGIN_TTL_MS)
    .run();
  if (Math.random() < 0.02) {
    await env.DB.prepare("DELETE FROM logins WHERE expires_at <= ?").bind(Date.now()).run();
  }
  return json({ loginId, loginResponse: result.loginResponse });
}

/// Login, step 2: verify the handshake and, on success, start a session.
async function opaqueLoginFinish(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ loginId?: unknown; finishLoginRequest?: unknown }>(request);
  const loginId = str(body?.loginId);
  const finishLoginRequest = str(body?.finishLoginRequest);
  if (!loginId || !finishLoginRequest) return json({ error: "invalid_request" }, 400);

  const row = await env.DB.prepare("SELECT account_id, server_state, expires_at FROM logins WHERE id = ?")
    .bind(loginId)
    .first<{ account_id: string | null; server_state: string; expires_at: number }>();
  if (!row || row.expires_at <= Date.now()) return json({ error: "invalid_credentials" }, 401);
  await env.DB.prepare("DELETE FROM logins WHERE id = ?").bind(loginId).run();

  try {
    finish_login(row.server_state, finishLoginRequest);
  } catch {
    return json({ error: "invalid_credentials" }, 401);
  }
  if (!row.account_id) return json({ error: "invalid_credentials" }, 401);

  // 2FA is mandatory: never start a session here. Hand back a ticket and let the
  // client complete the second factor (or set it up when the account has none).
  const account = await env.DB.prepare("SELECT totp_enabled_at FROM accounts WHERE id = ?")
    .bind(row.account_id)
    .first<{ totp_enabled_at: number | null }>();
  if (account?.totp_enabled_at) {
    return json({ twoFactorRequired: true, ticket: await startTicket(env, row.account_id, "totp") });
  }
  return json({ enrollRequired: true, ticket: await startTicket(env, row.account_id, "enroll") });
}

/// Conversion: attach an OPAQUE record to an already-authenticated (legacy) account.
async function opaqueUpgradeStart(env: Env, account: AccountRow, request: Request): Promise<Response> {
  const body = await readJson<{ registrationRequest?: unknown }>(request);
  const registrationRequest = str(body?.registrationRequest);
  if (!registrationRequest) return json({ error: "invalid_request" }, 400);
  try {
    const registrationResponse = create_registration_response(env.OPAQUE_SERVER_SETUP, account.email, registrationRequest);
    return json({ registrationResponse });
  } catch {
    return json({ error: "invalid_request" }, 400);
  }
}

async function opaqueUpgradeFinish(env: Env, account: AccountRow, request: Request): Promise<Response> {
  const body = await readJson<{ registrationRecord?: unknown }>(request);
  const registrationRecord = str(body?.registrationRecord);
  if (!registrationRecord || !is_valid_registration_record(registrationRecord)) {
    return json({ error: "invalid_request" }, 400);
  }
  // A legacy account being converted to OPAQUE has not really changed its password; an account
  // that is already OPAQUE and registers again has. Only the latter gets a new timestamp.
  const before = await env.DB.prepare("SELECT scheme FROM accounts WHERE id = ?")
    .bind(account.id)
    .first<{ scheme: string }>();
  const changedAt = before?.scheme === "opaque" ? Date.now() : null;
  await env.DB.prepare(
    "UPDATE accounts SET opaque_record = ?, scheme = 'opaque', password_changed_at = COALESCE(?, password_changed_at) WHERE id = ?",
  )
    .bind(registrationRecord, changedAt, account.id)
    .run();
  if (changedAt) {
    // The password changed: every session minted with the old one is now stale. Sign the other
    // devices out, so a stolen token does not survive the user's reaction (the red-team report,
    // S-06). This device keeps its session.
    const token = bearerToken(request);
    const currentHash = token ? await sha256Hex(token) : "";
    await env.DB.prepare("DELETE FROM sessions WHERE account_id = ? AND token_hash != ?")
      .bind(account.id, currentHash)
      .run();
  }
  return json({ ok: true, passwordChangedAt: changedAt ?? account.password_changed_at ?? null });
}

// ----- Two-step verification handlers -----

/// Enrolment, step 1: generate a secret for the account behind the ticket.
async function totpEnrollStart(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ ticket?: unknown }>(request);
  const ticket = str(body?.ticket);
  if (!ticket) return json({ error: "invalid_request" }, 400);
  if (!(await allow(env, `totpenroll:${clientIp(request)}`, 60, 600))) return json({ error: "rate_limited" }, 429);
  const accountId = await ticketAccount(env, ticket, "enroll");
  if (!accountId) return json({ error: "invalid_ticket" }, 401);

  const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
  await env.DB.prepare(
    "INSERT INTO totp_pending (account_id, secret, expires_at) VALUES (?, ?, ?) ON CONFLICT(account_id) DO UPDATE SET secret = excluded.secret, expires_at = excluded.expires_at",
  )
    .bind(accountId, secret, Date.now() + TICKET_TTL_MS)
    .run();
  const email = (await env.DB.prepare("SELECT email FROM accounts WHERE id = ?").bind(accountId).first<{ email: string }>())
    ?.email ?? "";
  const otpauthUri = `otpauth://totp/${encodeURIComponent(`Lados:${email}`)}?secret=${secret}&issuer=Lados&algorithm=SHA1&digits=6&period=30`;
  return json({ secret, otpauthUri });
}

/// Enrolment, step 2: confirm a code, enable 2FA, return backup codes and a session.
async function totpEnrollConfirm(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ ticket?: unknown; code?: unknown }>(request);
  const ticket = str(body?.ticket);
  const code = str(body?.code);
  if (!ticket || !code) return json({ error: "invalid_request" }, 400);
  if (!(await allow(env, `totpconfirm:${clientIp(request)}`, 60, 600))) return json({ error: "rate_limited" }, 429);
  const accountId = await ticketAccount(env, ticket, "enroll");
  if (!accountId) return json({ error: "invalid_ticket" }, 401);

  const pending = await env.DB.prepare("SELECT secret, expires_at FROM totp_pending WHERE account_id = ?")
    .bind(accountId)
    .first<{ secret: string; expires_at: number }>();
  if (!pending || pending.expires_at <= Date.now()) return json({ error: "no_pending_enrollment" }, 400);

  const step = await verifyTotpCode(pending.secret, code, null);
  if (step === null) return json({ error: "invalid_code" }, 401);

  await env.DB.prepare("UPDATE accounts SET totp_secret = ?, totp_enabled_at = ?, totp_last_step = ? WHERE id = ?")
    .bind(pending.secret, Date.now(), step, accountId)
    .run();
  await env.DB.prepare("DELETE FROM totp_pending WHERE account_id = ?").bind(accountId).run();
  const backupCodes = await issueBackupCodes(env, accountId);
  return json({ ...(await sessionAndPlan(env, accountId)), backupCodes });
}

/// Login, step 3: verify the authenticator code and start the session.
async function totpVerifyLogin(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ ticket?: unknown; code?: unknown }>(request);
  const ticket = str(body?.ticket);
  const code = str(body?.code);
  if (!ticket || !code) return json({ error: "invalid_request" }, 400);
  if (!(await allow(env, `totpverify:${clientIp(request)}`, 60, 600))) return json({ error: "rate_limited" }, 429);
  const accountId = await ticketAccount(env, ticket, "totp");
  if (!accountId) return json({ error: "invalid_ticket" }, 401);

  const account = await env.DB.prepare("SELECT totp_secret, totp_last_step FROM accounts WHERE id = ?")
    .bind(accountId)
    .first<{ totp_secret: string | null; totp_last_step: number | null }>();
  if (!account?.totp_secret) return json({ error: "no_totp" }, 400);

  const step = await verifyTotpCode(account.totp_secret, code, account.totp_last_step ?? null);
  if (step === null) return json({ error: "invalid_code" }, 401);
  await env.DB.prepare("UPDATE accounts SET totp_last_step = ? WHERE id = ?").bind(step, accountId).run();
  return json(await sessionAndPlan(env, accountId));
}

/// Login with a backup code instead of the app.
async function totpBackupLogin(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ ticket?: unknown; code?: unknown }>(request);
  const ticket = str(body?.ticket);
  const code = str(body?.code);
  if (!ticket || !code) return json({ error: "invalid_request" }, 400);
  if (!(await allow(env, `totpbackup:${clientIp(request)}`, 60, 600))) return json({ error: "rate_limited" }, 429);
  const accountId = await ticketAccount(env, ticket, "totp");
  if (!accountId) return json({ error: "invalid_ticket" }, 401);

  const hash = await sha256Hex(code.trim().toLowerCase());
  const row = await env.DB.prepare(
    "SELECT code_hash FROM backup_codes WHERE account_id = ? AND code_hash = ? AND used_at IS NULL",
  )
    .bind(accountId, hash)
    .first<{ code_hash: string }>();
  if (!row) return json({ error: "invalid_code" }, 401);
  await env.DB.prepare("UPDATE backup_codes SET used_at = ? WHERE account_id = ? AND code_hash = ?")
    .bind(Date.now(), accountId, hash)
    .run();
  return json(await sessionAndPlan(env, accountId));
}

async function me(env: Env, account: AccountRow): Promise<Response> {
  return json({
    id: account.id,
    plan: account.plan,
    planValidUntil: account.plan_valid_until ?? null,
    passwordChangedAt: account.password_changed_at ?? null,
  });
}

/// Whether an account may write to the cloud. `comp` and `active` have access; `trialing`,
/// `past_due` and `canceled` only until their period (`plan_valid_until`) has passed. A trial is
/// therefore time-limited here, with no background job needed to end it.
function hasActivePlan(account: AccountRow): boolean {
  if (account.plan === "comp" || account.plan === "active") return true;
  if (account.plan === "trialing" || account.plan === "past_due" || account.plan === "canceled") {
    return account.plan_valid_until != null && account.plan_valid_until > Date.now();
  }
  return false;
}

// ----- Billing (Paddle) -----
//
// The server is the only writer of `plan`: the client can start a checkout, but entitlement
// changes come exclusively from a signed webhook. Each endpoint depends only on what it needs —
// selling needs the API key + price, the webhook needs its secret — so a missing secret disables
// the webhook (and, with it, plan changes) instead of all of billing. See docs/BILLING.md.

const TRIAL_MS = 14 * 24 * 60 * 60 * 1000;

/// How long a failed renewal keeps access while Paddle retries the charge (dunning). Without
/// this, one declined card would freeze sync the instant the paid period ends.
const PAST_DUE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;

/// Whether the server can sell: an API key and a price. Missing the webhook secret does not turn
/// this off (it only disables the webhook that flips the plan).
function billingEnabled(env: Env): boolean {
  return Boolean(env.PADDLE_API_KEY && env.PADDLE_PRICE_ID);
}

/// Sandbox keys contain `_sdbx_`; everything else is production.
function paddleBase(env: Env): string {
  return (env.PADDLE_API_KEY ?? "").includes("_sdbx_") ? "https://sandbox-api.paddle.com" : "https://api.paddle.com";
}

/// Whether this email was granted complimentary access, whether or not it has registered yet.
async function isCompGranted(env: Env, email: string): Promise<boolean> {
  const row = await env.DB.prepare("SELECT 1 AS granted FROM comp_grants WHERE email = ?").bind(email).first();
  return Boolean(row);
}

/// The plan a brand-new account starts on: complimentary when its email was granted free access,
/// otherwise a 14-day trial once billing is set up (an API key and a price exist), otherwise
/// simply active (so a server without Paddle just works).
async function initialPlan(env: Env, email: string): Promise<{ plan: string; validUntil: number | null }> {
  if (await isCompGranted(env, email)) return { plan: "comp", validUntil: null };
  return billingEnabled(env) ? { plan: "trialing", validUntil: Date.now() + TRIAL_MS } : { plan: "active", validUntil: null };
}

/// Maps a Paddle subscription status and period to our entitlement. A live subscription that is
/// scheduled to cancel keeps working until that date, so it reads as `canceled` with that end.
function planFromSubscription(subscription: {
  status?: string;
  current_billing_period?: { ends_at?: string };
  scheduled_change?: { action?: string; effective_at?: string } | null;
}): { plan: string; validUntil: number | null } {
  const ends = subscription.current_billing_period?.ends_at ? Date.parse(subscription.current_billing_period.ends_at) : NaN;
  const validUntil = Number.isFinite(ends) ? ends : null;
  const scheduled = subscription.scheduled_change;
  if (subscription.status === "active" && scheduled?.action === "cancel") {
    const at = scheduled.effective_at ? Date.parse(scheduled.effective_at) : NaN;
    return { plan: "canceled", validUntil: Number.isFinite(at) ? at : validUntil };
  }
  switch (subscription.status) {
    case "active":
      return { plan: "active", validUntil };
    case "trialing":
      return { plan: "trialing", validUntil };
    case "past_due":
      // Paddle is retrying the charge; keep syncing for a while so a declined card does not
      // freeze the account at once. The grace runs from the end of the paid period.
      return { plan: "past_due", validUntil: (validUntil ?? Date.now()) + PAST_DUE_GRACE_MS };
    case "canceled":
      return { plan: "canceled", validUntil };
    default:
      return { plan: "expired", validUntil: Date.now() };
  }
}

/// Verifies Paddle's `Paddle-Signature: ts=…;h1=…` header over `${ts}:${rawBody}`.
async function verifyPaddleSignature(secret: string, header: string, body: string): Promise<boolean> {
  const parts: Record<string, string> = {};
  for (const pair of header.split(";")) {
    const index = pair.indexOf("=");
    if (index > 0) parts[pair.slice(0, index).trim()] = pair.slice(index + 1).trim();
  }
  const ts = parts.ts;
  const given = parts.h1;
  if (!ts || !given) return false;
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false; // replay window
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}:${body}`));
  return timingSafeEqual(toHex(digest), given);
}

/// Applies a billing update to the account, matched by our account id (preferred) carried in
/// `custom_data`. Never trusts the client for entitlement — only the webhook calls this.
async function applyBilling(
  env: Env,
  accountId: string | undefined,
  customerId: string | undefined,
  subscriptionId: string | undefined,
  plan: { plan: string; validUntil: number | null } | undefined,
): Promise<void> {
  if (!accountId) return;
  await env.DB.prepare(
    `UPDATE accounts
        SET plan = COALESCE(?, plan),
            plan_valid_until = COALESCE(?, plan_valid_until),
            billing_provider = 'paddle',
            billing_customer_id = COALESCE(?, billing_customer_id),
            billing_subscription_id = COALESCE(?, billing_subscription_id)
      WHERE id = ?`,
  )
    .bind(plan?.plan ?? null, plan?.validUntil ?? null, customerId ?? null, subscriptionId ?? null, accountId)
    .run();
}

/// Creates a Paddle checkout bound to this account and returns its hosted URL.
async function createCheckout(env: Env, account: AccountRow): Promise<Response> {
  if (!billingEnabled(env)) return json({ error: "billing_unavailable" }, 503);
  // Never open a second subscription: an account that already has one (or complimentary access)
  // must not be able to create another and be charged twice.
  if (account.plan === "comp") return json({ error: "not_billable" }, 409);
  if (account.billing_subscription_id && hasActivePlan(account)) {
    return json({ error: "already_subscribed" }, 409);
  }
  const response = await fetch(`${paddleBase(env)}/transactions`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${env.PADDLE_API_KEY}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      items: [{ price_id: env.PADDLE_PRICE_ID, quantity: 1 }],
      custom_data: { accountId: account.id },
      collection_mode: "automatic",
    }),
  });
  const body = (await response.json().catch(() => ({}))) as {
    data?: { checkout?: { url?: string } };
    error?: { code?: string; detail?: string };
  };
  const url = body.data?.checkout?.url;
  if (!response.ok || !url) {
    return json(
      { error: "checkout_failed", paddleStatus: response.status, paddleCode: body.error?.code ?? null },
      502,
    );
  }
  return json({ url });
}

/// Cancels at the end of the paid period (access continues until then).
async function cancelSubscription(env: Env, account: AccountRow): Promise<Response> {
  if (!env.PADDLE_API_KEY) return json({ error: "billing_unavailable" }, 503);
  const subscriptionId = account.billing_subscription_id;
  if (!subscriptionId) return json({ error: "no_subscription" }, 400);
  const response = await fetch(`${paddleBase(env)}/subscriptions/${subscriptionId}/cancel`, {
    method: "POST",
    headers: { authorization: `Bearer ${env.PADDLE_API_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({ effective_from: "next_billing_period" }),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { error?: { code?: string } };
    const code = body.error?.code ?? null;
    // Paddle rejects a second change while one is pending; the client should just refresh.
    if (code === "subscription_locked_pending_changes") return json({ error: "cancel_pending" }, 409);
    return json({ error: "cancel_failed", paddleStatus: response.status, paddleCode: code }, 502);
  }
  return json({ ok: true });
}

/// Undoes a scheduled cancellation, so the subscription keeps renewing instead of ending.
async function resumeSubscription(env: Env, account: AccountRow): Promise<Response> {
  if (!env.PADDLE_API_KEY) return json({ error: "billing_unavailable" }, 503);
  const subscriptionId = account.billing_subscription_id;
  if (!subscriptionId) return json({ error: "no_subscription" }, 400);
  const response = await fetch(`${paddleBase(env)}/subscriptions/${subscriptionId}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${env.PADDLE_API_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({ scheduled_change: null }),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { error?: { code?: string } };
    return json({ error: "resume_failed", paddleStatus: response.status, paddleCode: body.error?.code ?? null }, 502);
  }
  return json({ ok: true });
}

/// Paddle webhook: verify, dedupe, then flip the plan. Never called by the client.
async function paddleWebhook(env: Env, request: Request): Promise<Response> {
  if (!env.PADDLE_WEBHOOK_SECRET) return json({ error: "billing_unavailable" }, 503);
  const raw = await request.text();
  const signature = request.headers.get("paddle-signature") ?? "";
  if (!(await verifyPaddleSignature(env.PADDLE_WEBHOOK_SECRET, signature, raw))) {
    return json({ error: "invalid_signature" }, 401);
  }

  let event: {
    event_id?: string;
    event_type?: string;
    data?: {
      id?: string;
      status?: string;
      customer_id?: string;
      subscription_id?: string;
      action?: string;
      current_billing_period?: { ends_at?: string };
      scheduled_change?: { action?: string; effective_at?: string } | null;
      custom_data?: { accountId?: string };
    };
  };
  try {
    event = JSON.parse(raw);
  } catch {
    return json({ error: "invalid_json" }, 400);
  }
  const eventId = event.event_id;
  if (!eventId) return json({ error: "invalid_event" }, 400);

  // Idempotency: retries of the same event must be a no-op.
  const recorded = await env.DB.prepare("INSERT OR IGNORE INTO billing_events (id, received_at) VALUES (?, ?)")
    .bind(eventId, Date.now())
    .run();
  if ((recorded.meta.changes ?? 0) === 0) return json({ ok: true, duplicate: true });

  const type = event.event_type ?? "";
  const data = event.data ?? {};

  if (type.startsWith("subscription.")) {
    await applyBilling(env, data.custom_data?.accountId, data.customer_id, data.id, planFromSubscription(data));
  } else if (type === "transaction.completed") {
    // The subscription events set the plan; this records the customer id meanwhile.
    await applyBilling(env, data.custom_data?.accountId, data.customer_id, undefined, undefined);
  } else if ((type === "adjustment.created" || type === "adjustment.updated") && data.subscription_id) {
    if ((data.action === "refund" || data.action === "chargeback") && data.status === "approved") {
      await env.DB.prepare("UPDATE accounts SET plan = 'expired', plan_valid_until = ? WHERE billing_subscription_id = ?")
        .bind(Date.now(), data.subscription_id)
        .run();
    }
  }

  return json({ ok: true });
}

async function listVaults(env: Env, account: AccountRow): Promise<Response> {
  const { results } = await env.DB.prepare(
    "SELECT id, name, name_cipher, vault_uuid, version, updated_at FROM vaults WHERE account_id = ? ORDER BY updated_at DESC",
  )
    .bind(account.id)
    .all();
  return json({ vaults: results ?? [] });
}

async function createVault(env: Env, account: AccountRow, request: Request): Promise<Response> {
  const body = await readJson<{ vaultUuid?: string; nameCipher?: string }>(request);
  const vaultUuid = body?.vaultUuid?.slice(0, 100) || null;
  const nameCipher = body?.nameCipher?.slice(0, 5000) || null;

  // The vault's own id is its identity: reuse the existing cloud copy instead of making
  // a second one for the same vault.
  if (vaultUuid) {
    const existing = await env.DB.prepare(
      "SELECT id, version FROM vaults WHERE account_id = ? AND vault_uuid = ?",
    )
      .bind(account.id, vaultUuid)
      .first<{ id: string; version: number }>();
    if (existing) return json({ id: existing.id, version: existing.version });
  }

  const id = crypto.randomUUID();
  await env.DB.prepare(
    "INSERT INTO vaults (id, account_id, name, name_cipher, vault_uuid, version, updated_at) VALUES (?, ?, '', ?, ?, 0, ?)",
  )
    .bind(id, account.id, nameCipher, vaultUuid, Date.now())
    .run();
  return json({ id, version: 0 });
}

/// Loads a vault row owned by the account, or null.
async function ownedVault(env: Env, account: AccountRow, id: string) {
  return env.DB.prepare(
    "SELECT id, name, version FROM vaults WHERE id = ? AND account_id = ?",
  )
    .bind(id, account.id)
    .first<{ id: string; name: string; version: number }>();
}

/// Updates only a vault's encrypted label (its name). The server still cannot read it, and any
/// legacy plaintext label left by older versions is cleared at the same time.
async function patchVaultLabel(env: Env, account: AccountRow, id: string, request: Request): Promise<Response> {
  const vault = await ownedVault(env, account, id);
  if (!vault) return json({ error: "not_found" }, 404);
  const body = await readJson<{ nameCipher?: string }>(request);
  if (!body?.nameCipher) return json({ error: "invalid_request" }, 400);
  await env.DB.prepare("UPDATE vaults SET name_cipher = ?, name = '', updated_at = ? WHERE id = ? AND account_id = ?")
    .bind(body.nameCipher.slice(0, 5000), Date.now(), id, account.id)
    .run();
  return json({ ok: true });
}

function blobKey(vaultId: string, version: number): string {
  return `vaults/${vaultId}/v${version}`;
}

async function getVault(env: Env, account: AccountRow, id: string): Promise<Response> {
  const vault = await ownedVault(env, account, id);
  if (!vault) return json({ error: "not_found" }, 404);
  if (vault.version === 0) return json({ version: 0, blob: null });

  const object = await env.BLOBS.get(blobKey(id, vault.version));
  if (!object) return json({ error: "blob_missing" }, 500);
  const bytes = new Uint8Array(await object.arrayBuffer());
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return json({ version: vault.version, blob: btoa(binary) });
}

/// Stores a new version if `If-Match` matches the current one (optimistic concurrency).
async function putVault(env: Env, account: AccountRow, id: string, request: Request): Promise<Response> {
  const vault = await ownedVault(env, account, id);
  if (!vault) return json({ error: "not_found" }, 404);
  if (!(await allow(env, `put:${account.id}`, 240, 900))) return json({ error: "rate_limited" }, 429);

  const ifMatch = request.headers.get("if-match");
  if (ifMatch === null) {
    // Without `If-Match` a PUT overwrites whatever is there, blind. Require it so a client always
    // states which version it is replacing (the red-team report, S-17). The app always sends it.
    return json({ error: "if_match_required", version: vault.version }, 428);
  }
  const base = Number(ifMatch);
  if (base !== vault.version) return json({ error: "conflict", version: vault.version }, 409);

  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.byteLength === 0) return json({ error: "empty" }, 400);
  if (bytes.byteLength > 8 * 1024 * 1024) return json({ error: "too_large" }, 413);

  const used = await env.DB.prepare(
    "SELECT COALESCE(SUM(size), 0) AS total FROM vaults WHERE account_id = ? AND id != ?",
  )
    .bind(account.id, id)
    .first<{ total: number }>();
  if ((used?.total ?? 0) + bytes.byteLength > ACCOUNT_QUOTA_BYTES) {
    return json({ error: "quota_exceeded" }, 413);
  }

  const next = vault.version + 1;
  // Immutable, versioned blob first (an orphan is harmless), then the atomic version bump.
  await env.BLOBS.put(blobKey(id, next), bytes);
  const result = await env.DB.prepare(
    "UPDATE vaults SET version = ?, updated_at = ?, size = ? WHERE id = ? AND version = ?",
  )
    .bind(next, Date.now(), bytes.byteLength, id, vault.version)
    .run();
  const changed = result.meta.changes ?? 0;
  if (changed === 0) return json({ error: "conflict", version: vault.version }, 409);

  // Keep only the current blob: the client already merged, so older versions are dead weight.
  // This bounds storage to one blob per vault no matter how many edits a user makes.
  if (vault.version > 0) {
    await env.BLOBS.delete(blobKey(id, vault.version));
  }
  return json({ version: next });
}

async function deleteVault(env: Env, account: AccountRow, id: string): Promise<Response> {
  const vault = await ownedVault(env, account, id);
  if (!vault) return json({ error: "not_found" }, 404);
  // Remove the stored blobs too, so nothing is left behind in R2.
  const listed = await env.BLOBS.list({ prefix: `vaults/${id}/` });
  if (listed.objects.length > 0) {
    await env.BLOBS.delete(listed.objects.map((object) => object.key));
  }
  await env.DB.prepare("DELETE FROM vaults WHERE id = ? AND account_id = ?")
    .bind(id, account.id)
    .run();
  return json({ ok: true });
}

/// Deletes the account, its vault rows, its session tokens and its stored blobs.
/// Stops a live Paddle subscription before its account is erased. Returns an error response only
/// when cancellation could not be confirmed for a reason that would leave the user being charged
/// (bad credentials, rate limiting, a Paddle outage); an already-cancelled subscription is fine.
async function cancelSubscriptionForDeletion(env: Env, account: AccountRow): Promise<Response | null> {
  if (!account.billing_subscription_id || !env.PADDLE_API_KEY) return null;
  let response: Response;
  try {
    response = await fetch(`${paddleBase(env)}/subscriptions/${account.billing_subscription_id}/cancel`, {
      method: "POST",
      headers: { authorization: `Bearer ${env.PADDLE_API_KEY}`, "content-type": "application/json" },
      body: JSON.stringify({ effective_from: "immediately" }),
    });
  } catch {
    return json({ error: "cancel_failed", paddleStatus: 0 }, 502);
  }
  if (response.ok) return null;
  const blocking =
    response.status === 401 || response.status === 403 || response.status === 429 || response.status >= 500;
  if (!blocking) return null; // already cancelled / not cancellable — safe to erase
  const body = (await response.json().catch(() => ({}))) as { error?: { code?: string } };
  return json({ error: "cancel_failed", paddleStatus: response.status, paddleCode: body.error?.code ?? null }, 502);
}

async function deleteAccount(env: Env, account: AccountRow): Promise<Response> {
  // Deleting is irreversible, so require a session created by a *recent* sign-in: the app
  // re-authenticates (a fresh OPAQUE login) just before deleting. A stolen 30-day token alone no
  // longer suffices (the red-team report, M7). A session's creation time is `expires_at` minus the
  // fixed TTL, so no extra column is needed.
  const ttlMs = Number(env.TOKEN_TTL_SECONDS || "2592000") * 1000;
  const created = (account.session_expires_at ?? 0) - ttlMs;
  if (!account.session_expires_at || Date.now() - created > REAUTH_WINDOW_MS) {
    return json({ error: "reauth_required" }, 403);
  }
  // Stop billing first: never leave a live subscription attached to an account we are erasing.
  const failure = await cancelSubscriptionForDeletion(env, account);
  if (failure) return failure;
  const { results } = await env.DB.prepare("SELECT id FROM vaults WHERE account_id = ?")
    .bind(account.id)
    .all<{ id: string }>();
  for (const vault of results ?? []) {
    const listed = await env.BLOBS.list({ prefix: `vaults/${vault.id}/` });
    if (listed.objects.length > 0) {
      await env.BLOBS.delete(listed.objects.map((object) => object.key));
    }
  }
  await env.DB.prepare("DELETE FROM vaults WHERE account_id = ?").bind(account.id).run();
  await env.DB.prepare("DELETE FROM sessions WHERE account_id = ?").bind(account.id).run();
  await env.DB.prepare("DELETE FROM accounts WHERE id = ?").bind(account.id).run();
  return json({ ok: true });
}

// ----- Admin: complimentary access -----

/// Whether the request carries the admin token. Admin routes stay disabled (404) until the
/// ADMIN_TOKEN secret exists, so a default deployment simply does not expose them.
function adminAuthorized(env: Env, request: Request): boolean {
  if (!env.ADMIN_TOKEN) return false;
  const given = bearerToken(request) ?? "";
  return given.length > 0 && timingSafeEqual(given, env.ADMIN_TOKEN);
}

/// Lists the emails granted free access.
async function adminListComp(env: Env): Promise<Response> {
  const { results } = await env.DB.prepare(
    "SELECT email, note, created_at FROM comp_grants ORDER BY created_at DESC",
  ).all();
  return json({ grants: results ?? [] });
}

/// Grants free access. An existing account is upgraded immediately; otherwise the grant is stored
/// and picked up when the person registers.
async function adminGrantComp(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ email?: unknown; note?: unknown }>(request);
  const email = str(body?.email)?.trim().toLowerCase();
  if (!email || !email.includes("@")) return json({ error: "invalid_request" }, 400);
  await env.DB.prepare(
    "INSERT INTO comp_grants (email, note, created_at) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET note = excluded.note",
  )
    .bind(email, str(body?.note), Date.now())
    .run();
  const result = await env.DB.prepare("UPDATE accounts SET plan = 'comp', plan_valid_until = NULL WHERE email = ?")
    .bind(email)
    .run();
  return json({ ok: true, accountFound: (result.meta.changes ?? 0) > 0 });
}

/// Revokes free access: the grant is removed and an existing comp account becomes read-only (it
/// can subscribe if it wants access back).
async function adminRevokeComp(env: Env, request: Request): Promise<Response> {
  const body = await readJson<{ email?: unknown }>(request);
  const email = str(body?.email)?.trim().toLowerCase();
  if (!email || !email.includes("@")) return json({ error: "invalid_request" }, 400);
  await env.DB.prepare("DELETE FROM comp_grants WHERE email = ?").bind(email).run();
  const result = await env.DB.prepare(
    "UPDATE accounts SET plan = 'expired', plan_valid_until = NULL WHERE email = ? AND plan = 'comp'",
  )
    .bind(email)
    .run();
  return json({ ok: true, accountUpdated: (result.meta.changes ?? 0) > 0 });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    try {
      // Auth is OPAQUE-only: the legacy fast-verifier register and login endpoints are gone.
      if (path === "/auth/register/start" && method === "POST") return await opaqueRegisterStart(env, request);
      if (path === "/auth/register/finish" && method === "POST") return await opaqueRegisterFinish(env, request);
      if (path === "/auth/login/start" && method === "POST") return await opaqueLoginStart(env, request);
      if (path === "/auth/login/finish" && method === "POST") return await opaqueLoginFinish(env, request);
      if (path === "/auth/totp/enroll" && method === "POST") return await totpEnrollStart(env, request);
      if (path === "/auth/totp/enroll/confirm" && method === "POST") return await totpEnrollConfirm(env, request);
      if (path === "/auth/totp/verify" && method === "POST") return await totpVerifyLogin(env, request);
      if (path === "/auth/totp/backup" && method === "POST") return await totpBackupLogin(env, request);
      if (path === "/health") return json({ ok: true });
      if (path === "/billing/webhook" && method === "POST") {
        if (!(await allow(env, `webhook:ip:${clientIp(request)}`, 240, 60))) return json({ error: "rate_limited" }, 429);
        return await paddleWebhook(env, request);
      }

      // Admin: complimentary access. Disabled (404) until the ADMIN_TOKEN secret is set.
      if (path === "/admin/comp") {
        if (!adminAuthorized(env, request)) return json({ error: "not_found" }, 404);
        if (method === "GET") return await adminListComp(env);
        if (method === "POST") return await adminGrantComp(env, request);
        if (method === "DELETE") return await adminRevokeComp(env, request);
        return json({ error: "not_found" }, 404);
      }

      const account = await authenticate(env, request);
      if (!account) return json({ error: "unauthorized" }, 401);

      if (path === "/auth/upgrade/start" && method === "POST") return await opaqueUpgradeStart(env, account, request);
      if (path === "/auth/upgrade/finish" && method === "POST") return await opaqueUpgradeFinish(env, account, request);

      if (path === "/account" && method === "DELETE") {
        if (!(await allow(env, `delaccount:${account.id}`, 10, 3600))) return json({ error: "rate_limited" }, 429);
        return await deleteAccount(env, account);
      }

      // "Sign out everywhere": revoke every session except the one making this request.
      if (path === "/sessions" && method === "DELETE") {
        if (!(await allow(env, `delsessions:${account.id}`, 30, 3600))) return json({ error: "rate_limited" }, 429);
        const token = bearerToken(request);
        const currentHash = token ? await sha256Hex(token) : "";
        await env.DB.prepare("DELETE FROM sessions WHERE account_id = ? AND token_hash != ?")
          .bind(account.id, currentHash)
          .run();
        return json({ ok: true });
      }

      // Billing: the client may start a checkout or cancel, but entitlement itself is only ever
      // changed by the webhook. These stay available when the plan has lapsed, so a user can renew.
      if (path === "/billing/checkout" && method === "POST") {
        if (!(await allow(env, `billing:${account.id}`, 30, 3600))) return json({ error: "rate_limited" }, 429);
        return await createCheckout(env, account);
      }
      if (path === "/billing/cancel" && method === "POST") {
        if (!(await allow(env, `billing:${account.id}`, 30, 3600))) return json({ error: "rate_limited" }, 429);
        return await cancelSubscription(env, account);
      }
      if (path === "/billing/resume" && method === "POST") {
        if (!(await allow(env, `billing:${account.id}`, 30, 3600))) return json({ error: "rate_limited" }, 429);
        return await resumeSubscription(env, account);
      }

      // `/me` and every read stay available even when the plan lapsed, so the app can show the
      // status and the user can always download — and delete — their own cloud data.
      if (path === "/me" && method === "GET") {
        if (!(await allow(env, `me:${account.id}`, 240, 60))) return json({ error: "rate_limited" }, 429);
        return await me(env, account);
      }
      if (path === "/vaults" && method === "GET") {
        if (!(await allow(env, `listvaults:${account.id}`, 240, 60))) return json({ error: "rate_limited" }, 429);
        return await listVaults(env, account);
      }

      const match = path.match(/^\/vaults\/([^/]+)$/);
      if (match) {
        const id = match[1];
        if (method === "GET") return await getVault(env, account, id);
        if (method === "DELETE") return await deleteVault(env, account, id);
        if (method === "PATCH") return await patchVaultLabel(env, account, id, request);
      }

      // Writing new encrypted data needs an active plan.
      if (!hasActivePlan(account)) return json({ error: "payment_required", plan: account.plan }, 402);

      if (path === "/vaults" && method === "POST") return await createVault(env, account, request);
      if (match && method === "PUT") return await putVault(env, account, match[1], request);

      return json({ error: "not_found" }, 404);
    } catch (error) {
      // Never echo the exception: it can carry SQL, stack or internal detail (the red-team report,
      // S-04). Log it for the operator; answer with a bare code.
      console.error("unhandled", error);
      return json({ error: "server_error" }, 500);
    }
  },
};
