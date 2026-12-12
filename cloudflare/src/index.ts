interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  API_TOKEN: string;
  APP_PASSWORD_HASH: string;
  AUTH_SIGNING_KEY: string;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
}

type DesiredState = "WAKE" | "SLEEP" | "HIBERNATE";
type ActualState = "ONLINE" | "SLEEPING" | "HIBERNATING" | "WAKING";

const desiredStates: DesiredState[] = ["WAKE", "SLEEP", "HIBERNATE"];
const actualStates: ActualState[] = ["ONLINE", "SLEEPING", "HIBERNATING", "WAKING"];
const machineIdPattern = /^[a-zA-Z0-9_-]{1,64}$/;
const passwordHashRounds = 4;
const passwordHashIterationsPerRound = 100_000;
const commandLogRetentionMs = 24 * 60 * 60 * 1000;
const commandLogCleanupIntervalMs = 15 * 60 * 1000;
let commandLogCleanupLastRun = 0;
let commandLogCleanupPromise: Promise<void> | null = null;

function json(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" },
  });
}

function redirect(url: string, status = 303): Response {
  return new Response(null, {
    status,
    headers: { Location: url, "Cache-Control": "no-store" },
  });
}

function constantTimeEqual(left: string, right: string): boolean {
  const encoder = new TextEncoder();
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);

  for (let i = 0; i < length; i += 1) {
    difference |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }

  return difference === 0;
}

function isMachineId(value: unknown): value is string {
  return typeof value === "string" && machineIdPattern.test(value);
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function base64UrlDecode(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function hmacKey(
  secret: string,
  usage: ("sign" | "verify")[],
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    usage,
  );
}

async function createSignedToken(
  purpose: string,
  secret: string,
  lifetimeSeconds: number,
): Promise<string> {
  const payload = base64UrlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        purpose,
        expiresAt: Math.floor(Date.now() / 1000) + lifetimeSeconds,
        nonce: base64UrlEncode(crypto.getRandomValues(new Uint8Array(24))),
      }),
    ),
  );
  const key = await hmacKey(secret, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return `${payload}.${base64UrlEncode(new Uint8Array(signature))}`;
}

async function verifySignedToken(token: string, purpose: string, secret: string): Promise<boolean> {
  const [payload, signature, extra] = token.split(".");
  if (!payload || !signature || extra) return false;
  try {
    const data: unknown = JSON.parse(new TextDecoder().decode(base64UrlDecode(payload)));
    if (
      data === null ||
      typeof data !== "object" ||
      !("purpose" in data) ||
      !("expiresAt" in data) ||
      data.purpose !== purpose ||
      typeof data.expiresAt !== "number" ||
      data.expiresAt <= Math.floor(Date.now() / 1000)
    ) {
      return false;
    }
    const key = await hmacKey(secret, ["verify"]);
    return await crypto.subtle.verify(
      "HMAC",
      key,
      base64UrlDecode(signature),
      new TextEncoder().encode(payload),
    );
  } catch {
    return false;
  }
}

function cookieValue(request: Request, name: string): string | undefined {
  const cookie = request.headers.get("Cookie") ?? "";
  return new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(cookie)?.[1];
}

async function hasSession(request: Request, secret: string): Promise<boolean> {
  const session = cookieValue(request, "rpc_session");
  return session ? verifySignedToken(session, "session", secret) : false;
}

async function isAuthorized(request: Request, env: Env): Promise<boolean> {
  const authorization = request.headers.get("Authorization") ?? "";
  const match = /^Bearer\s+(.+)$/i.exec(authorization);
  return Boolean(
    (match && constantTimeEqual(match[1], env.API_TOKEN)) ||
      (await hasSession(request, env.AUTH_SIGNING_KEY)),
  );
}

async function derivePasswordHash(password: string, salt: Uint8Array): Promise<Uint8Array> {
  let input = new TextEncoder().encode(password);
  for (let round = 0; round < passwordHashRounds; round += 1) {
    const key = await crypto.subtle.importKey("raw", input, "PBKDF2", false, ["deriveBits"]);
    const roundSalt = new Uint8Array(salt.length + 1);
    roundSalt.set(salt);
    roundSalt[salt.length] = round;
    const derived = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: roundSalt,
        iterations: passwordHashIterationsPerRound,
      },
      key,
      256,
    );
    input.fill(0);
    input = new Uint8Array(derived);
  }
  return input;
}

async function verifyPassword(password: string, encodedHash: string): Promise<boolean> {
  const [version, salt, expectedHash, extra] = encodedHash.split(".");
  if (version !== "v2" || !salt || !expectedHash || extra) return false;
  try {
    const derived = await derivePasswordHash(password, base64UrlDecode(salt));
    const matches = constantTimeEqual(base64UrlEncode(derived), expectedHash);
    derived.fill(0);
    return matches;
  } catch {
    return false;
  }
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const derived = await derivePasswordHash(password, salt);
  const encoded = base64UrlEncode(derived);
  derived.fill(0);
  return `v2.${base64UrlEncode(salt)}.${encoded}`;
}

async function getAppPasswordHash(env: Env): Promise<string> {
  const stored = await env.DB
    .prepare("SELECT setting_value FROM auth_settings WHERE setting_key = ?")
    .bind("app_password_hash")
    .first<{ setting_value: string }>();
  return stored?.setting_value || env.APP_PASSWORD_HASH || "";
}

async function hashResetToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return base64UrlEncode(new Uint8Array(digest));
}

async function issuePasswordResetToken(env: Env): Promise<string> {
  const now = new Date();
  const nowText = now.toISOString();
  await env.DB
    .prepare("DELETE FROM password_reset_tokens WHERE expires_at <= ? OR consumed_at IS NOT NULL")
    .bind(nowText)
    .run();

  const token = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await hashResetToken(token);
  const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();
  await env.DB
    .prepare("INSERT INTO password_reset_tokens (token_hash, expires_at) VALUES (?, ?)")
    .bind(tokenHash, expiresAt)
    .run();
  return token;
}

async function hasValidPasswordResetToken(token: string, env: Env): Promise<boolean> {
  const tokenHash = await hashResetToken(token);
  const row = await env.DB
    .prepare("SELECT 1 AS valid FROM password_reset_tokens WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?")
    .bind(tokenHash, new Date().toISOString())
    .first<{ valid: number }>();
  return row?.valid === 1;
}

async function consumePasswordResetToken(
  token: string,
  passwordHash: string,
  env: Env,
): Promise<boolean> {
  const tokenHash = await hashResetToken(token);
  const now = new Date().toISOString();
  const consumed = await env.DB
    .prepare(
      "UPDATE password_reset_tokens SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?",
    )
    .bind(now, tokenHash, now)
    .run();
  if (consumed.meta.changes !== 1) return false;

  await env.DB
    .prepare(
      `INSERT INTO auth_settings (setting_key, setting_value)
       VALUES ('app_password_hash', ?)
       ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value`,
    )
    .bind(passwordHash)
    .run();
  return true;
}

async function hashClientAddress(request: Request, secret: string): Promise<string> {
  const address = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const key = await hmacKey(secret, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(address));
  return base64UrlEncode(new Uint8Array(signature));
}

async function recordPasswordFailure(request: Request, env: Env): Promise<boolean> {
  const now = new Date();
  const nowText = now.toISOString();
  const cutoff = new Date(now.getTime() - 15 * 60 * 1000).toISOString();
  const addressHash = await hashClientAddress(request, env.AUTH_SIGNING_KEY);
  const row = await env.DB
    .prepare("SELECT attempts, window_started_at FROM auth_attempts WHERE address_hash = ?")
    .bind(addressHash)
    .first<{ attempts: number; window_started_at: string }>();

  if (row && row.window_started_at > cutoff && row.attempts >= 5) return true;

  await env.DB
    .prepare(
      `INSERT INTO auth_attempts (address_hash, attempts, window_started_at)
       VALUES (?, 1, ?)
       ON CONFLICT(address_hash) DO UPDATE SET
         attempts = CASE WHEN auth_attempts.window_started_at <= ? THEN 1 ELSE auth_attempts.attempts + 1 END,
         window_started_at = CASE WHEN auth_attempts.window_started_at <= ? THEN excluded.window_started_at ELSE auth_attempts.window_started_at END`,
    )
    .bind(addressHash, nowText, cutoff, cutoff)
    .run();

  return false;
}

async function verifyGoogleIdentity(
  idToken: string,
  clientId: string,
  expectedNonce: string,
): Promise<boolean> {
  const parts = idToken.split(".");
  if (parts.length !== 3) return false;
  try {
    const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0]))) as {
      alg?: string;
      kid?: string;
    };
    const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1]))) as {
      aud?: string | string[];
      azp?: string;
      email?: string;
      email_verified?: boolean | string;
      exp?: number;
      iat?: number;
      iss?: string;
      nonce?: string;
    };
    const validAudience =
      claims.aud === clientId ||
      (Array.isArray(claims.aud) &&
        claims.aud.length === 1 &&
        claims.aud[0] === clientId);
    if (
      header.alg !== "RS256" ||
      !header.kid ||
      (claims.iss !== "https://accounts.google.com" &&
        claims.iss !== "accounts.google.com") ||
      !validAudience ||
      (claims.azp !== undefined && claims.azp !== clientId) ||
      claims.email?.toLowerCase() !== "phongmythuan@gmail.com" ||
      !(claims.email_verified === true || claims.email_verified === "true") ||
      typeof claims.exp !== "number" ||
      claims.exp <= Math.floor(Date.now() / 1000) ||
      typeof claims.iat !== "number" ||
      claims.iat > Math.floor(Date.now() / 1000) + 60 ||
      claims.iat < Math.floor(Date.now() / 1000) - 10 * 60 ||
      claims.nonce !== expectedNonce
    ) {
      return false;
    }

    const response = await fetch("https://www.googleapis.com/oauth2/v3/certs");
    if (!response.ok) throw new Error(`Google signing-key request failed (${response.status})`);
    const keys = await response.json() as {
      keys?: Array<JsonWebKey & { kid?: string; kty?: string }>;
    };
    const jwk = keys.keys?.find((key) => key.kid === header.kid && key.kty === "RSA");
    if (!jwk) return false;
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    return crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      base64UrlDecode(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
  } catch (error) {
    console.error("Google identity verification failed", error);
    return false;
  }
}

async function parseJson(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const value: unknown = await request.json();
    return value !== null && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

async function machineExists(db: D1Database, machineId: string): Promise<boolean> {
  const row = await db
    .prepare("SELECT 1 AS found FROM machines WHERE machine_id = ?")
    .bind(machineId)
    .first<{ found: number }>();
  return row !== null;
}

async function cleanupExpiredCommandLogs(env: Env): Promise<void> {
  if (Date.now() - commandLogCleanupLastRun < commandLogCleanupIntervalMs) return;
  if (commandLogCleanupPromise) return commandLogCleanupPromise;

  commandLogCleanupPromise = (async () => {
    const cutoff = new Date(Date.now() - commandLogRetentionMs).toISOString();
    await env.DB
      .prepare("DELETE FROM command_logs WHERE created_at < ?")
      .bind(cutoff)
      .run();
    commandLogCleanupLastRun = Date.now();
  })();
  try {
    await commandLogCleanupPromise;
  } finally {
    commandLogCleanupPromise = null;
  }
}

async function getStatus(request: Request, env: Env): Promise<Response> {
  await cleanupExpiredCommandLogs(env);
  const machineId = new URL(request.url).searchParams.get("machine_id") ?? "win11-main";
  if (!isMachineId(machineId)) return json({ error: "Invalid machine_id" }, 400);
  const logCutoff = new Date(Date.now() - commandLogRetentionMs).toISOString();

  const machine = await env.DB
    .prepare("SELECT * FROM machines WHERE machine_id = ?")
    .bind(machineId)
    .first();
  if (!machine) return json({ error: "Machine not found" }, 404);

  const { results: logs } = await env.DB
    .prepare(
      `SELECT id, source, action, note, created_at
       FROM command_logs WHERE machine_id = ? AND created_at >= ?
       ORDER BY created_at DESC, id DESC LIMIT 20`,
    )
    .bind(machineId, logCutoff)
    .all();

  return json({ machine, logs });
}

async function setCommand(request: Request, env: Env): Promise<Response> {
  const body = await parseJson(request);
  if (!body) return json({ error: "Expected a JSON object" }, 400);

  const machineId = body.machine_id ?? "win11-main";
  const desiredState = body.desired_state;
  const source = body.source ?? "web-ui";
  const delay = body.sleep_delay_sec ?? 15;

  if (!isMachineId(machineId)) return json({ error: "Invalid machine_id" }, 400);
  if (!desiredStates.includes(desiredState as DesiredState)) {
    return json({ error: "desired_state must be WAKE, SLEEP, or HIBERNATE" }, 400);
  }
  if (source !== "web-ui" && source !== "api") {
    return json({ error: "source must be web-ui or api" }, 400);
  }
  if (!Number.isInteger(delay) || (delay as number) < 5 || (delay as number) > 3600) {
    return json({ error: "sleep_delay_sec must be an integer from 5 to 3600" }, 400);
  }
  if (!(await machineExists(env.DB, machineId))) return json({ error: "Machine not found" }, 404);

  const state = desiredState as DesiredState;
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB
      .prepare(
        `UPDATE machines SET desired_state = ?, sleep_delay_sec = ?, updated_at = ?
         WHERE machine_id = ?`,
      )
      .bind(state, delay, now, machineId),
    env.DB
      .prepare(
        `INSERT INTO command_logs (machine_id, source, action, note, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(machineId, source, `SET_${state}`, `Desired state changed to ${state}`, now),
  ]);

  return json({ ok: true, machine_id: machineId, desired_state: state, sleep_delay_sec: delay });
}

async function pollAgent(request: Request, env: Env): Promise<Response> {
  await cleanupExpiredCommandLogs(env);
  const url = new URL(request.url);
  const machineId = url.searchParams.get("machine_id") ?? "win11-main";
  const mode = url.searchParams.get("mode");

  if (!isMachineId(machineId)) return json({ error: "Invalid machine_id" }, 400);
  if (mode !== "daemon" && mode !== "wake-check") {
    return json({ error: "mode must be daemon or wake-check" }, 400);
  }

  const now = new Date().toISOString();
  const result = await env.DB
    .prepare("UPDATE machines SET last_seen = ? WHERE machine_id = ?")
    .bind(now, machineId)
    .run();
  if (result.meta.changes === 0) return json({ error: "Machine not found" }, 404);

  const machine = await env.DB
    .prepare(
      `SELECT machine_id, desired_state, sleep_delay_sec, updated_at
       FROM machines WHERE machine_id = ?`,
    )
    .bind(machineId)
    .first();
  if (!machine) return json({ error: "Machine not found" }, 404);

  return json({ ...machine, server_time: now });
}

async function acknowledge(request: Request, env: Env): Promise<Response> {
  const body = await parseJson(request);
  if (!body) return json({ error: "Expected a JSON object" }, 400);

  const machineId = body.machine_id ?? "win11-main";
  const actualState = body.actual_state;
  const note = body.note ?? "";

  if (!isMachineId(machineId)) return json({ error: "Invalid machine_id" }, 400);
  if (!actualStates.includes(actualState as ActualState)) {
    return json(
      { error: "actual_state must be ONLINE, SLEEPING, HIBERNATING, or WAKING" },
      400,
    );
  }
  if (typeof note !== "string" || note.length > 500) {
    return json({ error: "note must be a string of at most 500 characters" }, 400);
  }
  if (!(await machineExists(env.DB, machineId))) return json({ error: "Machine not found" }, 404);

  const state = actualState as ActualState;
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB
      .prepare("UPDATE machines SET actual_state = ?, last_ack = ?, updated_at = ? WHERE machine_id = ?")
      .bind(state, now, now, machineId),
    env.DB
      .prepare(
        `INSERT INTO command_logs (machine_id, source, action, note, created_at)
         VALUES (?, 'agent', ?, ?, ?)`,
      )
      .bind(machineId, `ACK_${state}`, note || null, now),
  ]);

  return json({ ok: true });
}

function loginPage(passwordAccepted: boolean): Response {
  const content = passwordAccepted
    ? `<p>Mật khẩu hợp lệ. Tiếp tục xác minh tài khoản Google được cho phép.</p><a class="button" href="/api/auth/google/start">Tiếp tục với Google</a>`
    : `<p>Cả mật khẩu và Google OAuth đều bắt buộc. Chỉ tài khoản Google đã xác minh <strong>phongmythuan@gmail.com</strong> được phép.</p>
<form id="password-form"><label>Mật khẩu ứng dụng<input id="password" type="password" autocomplete="current-password" minlength="14" required autofocus></label><button>Kiểm tra mật khẩu</button></form>`;
  return new Response(
    `<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>Remote Power Control · Đăng nhập</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:#0b1220;color:#e5edf8;font-family:Inter,ui-sans-serif,system-ui,sans-serif}.card{width:min(420px,100%);padding:26px;background:#111c2e;border:1px solid #26364f;border-radius:16px;box-shadow:0 14px 40px #0003}h1{margin-top:0;font-size:1.55rem}p{color:#a9bad1;line-height:1.5}label{display:grid;gap:8px;margin:20px 0;color:#bdcbe0}input{width:100%;padding:12px;background:#0a1322;border:1px solid #354761;border-radius:9px;color:#edf4ff}button,.button{display:block;width:100%;padding:12px;border:0;border-radius:9px;background:#2874e8;color:#fff;font-weight:650;text-align:center;text-decoration:none;cursor:pointer}button:disabled{opacity:.5}.secondary{display:block;margin-top:12px;color:#a9c8ff;text-align:center}#message{min-height:1.5em;color:#ff9393}
</style></head>
<body><main class="card"><h1>Remote Power Control</h1>${content}<a class="secondary" href="/api/auth/password-reset/google/start">Đặt lại mật khẩu bằng Google</a><p id="message" role="status" aria-live="polite"></p></main>
<script>
const form=document.querySelector("#password-form");if(form)form.addEventListener("submit",async event=>{event.preventDefault();const button=form.querySelector("button");button.disabled=true;const message=document.querySelector("#message");message.textContent="";try{const response=await fetch("/api/auth/password",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:document.querySelector("#password").value})});const result=await response.json();if(!response.ok)throw new Error(result.error||"Xác minh mật khẩu thất bại.");location.reload()}catch(error){message.textContent=error.message;button.disabled=false}});
const params=new URLSearchParams(location.search);if(params.has("login_error"))document.querySelector("#message").textContent="Đăng nhập Google thất bại hoặc tài khoản không được phép. Hãy thử lại.";if(params.has("password_reset"))document.querySelector("#message").textContent="Mật khẩu đã được đặt lại. Hãy đăng nhập bằng mật khẩu mới.";
</script></body></html>`,
    {
      headers: {
        "Cache-Control": "no-store",
        "Content-Type": "text/html; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}

function passwordResetPage(tokenValid: boolean): Response {
  const content = tokenValid
    ? `<p>Đã xác minh Google. Chọn mật khẩu ứng dụng mới (ít nhất 14 ký tự).</p>
<form id="reset-form"><label>Mật khẩu mới<input id="new-password" type="password" autocomplete="new-password" minlength="14" required autofocus></label><label>Nhập lại mật khẩu<input id="confirm-password" type="password" autocomplete="new-password" minlength="14" required></label><button>Đặt lại mật khẩu</button></form>`
    : `<p>Liên kết đặt lại không hợp lệ hoặc đã hết hạn. Bắt đầu lại bằng tài khoản Google được phép.</p>`;
  return new Response(
    `<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>Đặt lại mật khẩu · Remote Power Control</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:#0b1220;color:#e5edf8;font-family:Inter,ui-sans-serif,system-ui,sans-serif}.card{width:min(420px,100%);padding:26px;background:#111c2e;border:1px solid #26364f;border-radius:16px;box-shadow:0 14px 40px #0003}h1{margin-top:0;font-size:1.55rem}p{color:#a9bad1;line-height:1.5}label{display:grid;gap:8px;margin:20px 0;color:#bdcbe0}input{width:100%;padding:12px;background:#0a1322;border:1px solid #354761;border-radius:9px;color:#edf4ff}button,.button{display:block;width:100%;padding:12px;border:0;border-radius:9px;background:#2874e8;color:#fff;font-weight:650;text-align:center;text-decoration:none;cursor:pointer}button:disabled{opacity:.5}.secondary{display:block;margin-top:12px;color:#a9c8ff;text-align:center}#message{min-height:1.5em;color:#ff9393}
</style></head>
<body><main class="card"><h1>Đặt lại mật khẩu</h1>${content}<a class="secondary" href="/api/auth/password-reset/google/start">Bắt đầu lại với Google</a><p id="message" role="status" aria-live="polite"></p></main>
<script>
const form=document.querySelector("#reset-form");if(form)form.addEventListener("submit",async event=>{event.preventDefault();const button=form.querySelector("button");button.disabled=true;const message=document.querySelector("#message");message.textContent="";try{const response=await fetch("/api/auth/password/reset",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:document.querySelector("#new-password").value,confirmation:document.querySelector("#confirm-password").value})});const result=await response.json();if(!response.ok)throw new Error(result.error||"Không thể đặt lại mật khẩu.");location.assign("/?password_reset=success")}catch(error){message.textContent=error.message;button.disabled=false}});
</script></body></html>`,
    {
      headers: {
        "Cache-Control": "no-store",
        "Content-Type": "text/html; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}

function clearOAuthCookies(headers: Headers): void {
  for (const name of ["rpc_oauth_state", "rpc_oauth_nonce", "rpc_pkce", "rpc_oauth_flow"]) {
    headers.append("Set-Cookie", `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`);
  }
}

function clearAuthCookies(headers: Headers): void {
  clearOAuthCookies(headers);
  for (const name of ["rpc_password_stage", "rpc_password_reset"]) {
    headers.append("Set-Cookie", `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`);
  }
}

function isSameOrigin(request: Request): boolean {
  return request.headers.get("Origin") === new URL(request.url).origin;
}

async function passwordLogin(request: Request, env: Env): Promise<Response> {
  if (!env.AUTH_SIGNING_KEY) {
    return json({ error: "Authentication is not fully configured" }, 503);
  }
  if (!isSameOrigin(request)) return json({ error: "Invalid request origin" }, 403);
  const body = await parseJson(request);
  if (!body || typeof body.password !== "string" || body.password.length > 1024) {
    return json({ error: "Invalid password" }, 400);
  }
  const encodedHash = await getAppPasswordHash(env);
  if (!encodedHash) return json({ error: "Authentication is not fully configured" }, 503);

  if (await verifyPassword(body.password, encodedHash)) {
    const addressHash = await hashClientAddress(request, env.AUTH_SIGNING_KEY);
    await env.DB
      .prepare("DELETE FROM auth_attempts WHERE address_hash = ?")
      .bind(addressHash)
      .run();
    const stage = await createSignedToken("password", env.AUTH_SIGNING_KEY, 300);
    return Response.json(
      { ok: true },
      {
        headers: {
          "Cache-Control": "no-store",
          "Set-Cookie": `rpc_password_stage=${stage}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=300`,
        },
      },
    );
  }

  if (await recordPasswordFailure(request, env)) {
    return json({ error: "Too many failed attempts. Try again in 15 minutes." }, 429);
  }
  return json({ error: "Incorrect password" }, 401);
}

async function passwordResetComplete(request: Request, env: Env): Promise<Response> {
  if (!isSameOrigin(request)) return json({ error: "Invalid request origin" }, 403);
  const token = cookieValue(request, "rpc_password_reset");
  if (!token) return json({ error: "Reset authorization expired. Start again with Google." }, 401);

  const body = await parseJson(request);
  if (
    !body ||
    typeof body.password !== "string" ||
    typeof body.confirmation !== "string" ||
    body.password.length < 14 ||
    body.password.length > 1024 ||
    body.password !== body.confirmation
  ) {
    return json(
      { error: "Passwords must match and contain between 14 and 1024 characters." },
      400,
    );
  }
  if (!(await hasValidPasswordResetToken(token, env))) {
    return json({ error: "Reset authorization expired or already used. Start again with Google." }, 401);
  }

  const passwordHash = await hashPassword(body.password);
  if (!(await consumePasswordResetToken(token, passwordHash, env))) {
    return json({ error: "Reset authorization expired or already used. Start again with Google." }, 401);
  }

  if (env.AUTH_SIGNING_KEY) {
    const addressHash = await hashClientAddress(request, env.AUTH_SIGNING_KEY);
    await env.DB
      .prepare("DELETE FROM auth_attempts WHERE address_hash = ?")
      .bind(addressHash)
      .run();
  }

  const response = json({ ok: true });
  response.headers.append(
    "Set-Cookie",
    "rpc_password_reset=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
  );
  return response;
}

async function googleLoginStart(
  request: Request,
  env: Env,
  flow: "login" | "password-reset",
): Promise<Response> {
  if (flow === "login") {
    const stage = cookieValue(request, "rpc_password_stage");
    if (!stage || !(await verifySignedToken(stage, "password", env.AUTH_SIGNING_KEY))) {
      return redirect(new URL("/?login_error=password", request.url).toString());
    }
  }
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return json({ error: "Google OAuth is not configured" }, 503);
  }

  const state = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const nonce = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const verifier = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = base64UrlEncode(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
  );
  const redirectUri = new URL("/auth/google/callback", request.url).toString();
  const googleUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  googleUrl.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email",
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "select_account",
  }).toString();

  const response = redirect(googleUrl.toString(), 302);
  response.headers.append(
    "Set-Cookie",
    `rpc_oauth_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`,
  );
  response.headers.append(
    "Set-Cookie",
    `rpc_oauth_nonce=${nonce}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`,
  );
  response.headers.append(
    "Set-Cookie",
    `rpc_pkce=${verifier}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`,
  );
  response.headers.append(
    "Set-Cookie",
    `rpc_oauth_flow=${flow}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`,
  );
  return response;
}

async function googleLoginCallback(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const fail = (): Response => {
    const response = redirect(new URL("/?login_error=google", request.url).toString());
    clearAuthCookies(response.headers);
    return response;
  };
  const flow = cookieValue(request, "rpc_oauth_flow");
  const stage = cookieValue(request, "rpc_password_stage");
  const validFlow =
    flow === "password-reset" ||
    (flow === "login" &&
      stage !== undefined &&
      (await verifySignedToken(stage, "password", env.AUTH_SIGNING_KEY)));
  const expectedState = cookieValue(request, "rpc_oauth_state");
  const expectedNonce = cookieValue(request, "rpc_oauth_nonce");
  const verifier = cookieValue(request, "rpc_pkce");
  const state = url.searchParams.get("state");
  const code = url.searchParams.get("code");
  if (
    !env.GOOGLE_CLIENT_ID ||
    !env.GOOGLE_CLIENT_SECRET ||
    !env.AUTH_SIGNING_KEY ||
    !validFlow ||
    !expectedState ||
    !state ||
    !constantTimeEqual(state, expectedState) ||
    !expectedNonce ||
    !verifier ||
    !code
  ) {
    return fail();
  }

  try {
    const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        redirect_uri: new URL("/auth/google/callback", request.url).toString(),
        grant_type: "authorization_code",
        code_verifier: verifier,
      }),
    });
    if (!tokenResponse.ok) {
      console.error("Google token exchange failed", tokenResponse.status);
      return fail();
    }
    const tokens = await tokenResponse.json() as { id_token?: string };
    if (
      !tokens.id_token ||
      !(await verifyGoogleIdentity(tokens.id_token, env.GOOGLE_CLIENT_ID, expectedNonce))
    ) {
      return fail();
    }

    if (flow === "password-reset") {
      const resetToken = await issuePasswordResetToken(env);
      const response = redirect(new URL("/reset-password", request.url).toString());
      response.headers.append(
        "Set-Cookie",
        `rpc_password_reset=${resetToken}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`,
      );
      clearOAuthCookies(response.headers);
      response.headers.append(
        "Set-Cookie",
        "rpc_password_stage=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
      );
      return response;
    }

    const session = await createSignedToken("session", env.AUTH_SIGNING_KEY, 12 * 60 * 60);
    const response = redirect(new URL("/", request.url).toString());
    response.headers.append(
      "Set-Cookie",
      `rpc_session=${session}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200`,
    );
    clearAuthCookies(response.headers);
    return response;
  } catch (error) {
    console.error("Google OAuth callback failed", error);
    return fail();
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/api/auth/password") {
      try {
        return await passwordLogin(request, env);
      } catch (error) {
        console.error("Password authentication failed", error);
        return json({ error: "Internal server error" }, 500);
      }
    }
    if (request.method === "POST" && url.pathname === "/api/auth/password/reset") {
      try {
        return await passwordResetComplete(request, env);
      } catch (error) {
        console.error("Password reset failed", error);
        return json({ error: "Internal server error" }, 500);
      }
    }
    if (request.method === "GET" && url.pathname === "/api/auth/google/start") {
      try {
        return await googleLoginStart(request, env, "login");
      } catch (error) {
        console.error("Google OAuth start failed", error);
        return json({ error: "Internal server error" }, 500);
      }
    }
    if (request.method === "GET" && url.pathname === "/api/auth/password-reset/google/start") {
      try {
        return await googleLoginStart(request, env, "password-reset");
      } catch (error) {
        console.error("Password reset OAuth start failed", error);
        return json({ error: "Internal server error" }, 500);
      }
    }
    if (request.method === "GET" && url.pathname === "/auth/google/callback") {
      return googleLoginCallback(request, env);
    }
    if (request.method === "POST" && url.pathname === "/api/logout") {
      const response = json({ ok: true });
      if (isSameOrigin(request)) {
        response.headers.append(
          "Set-Cookie",
          "rpc_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
        );
      }
      return response;
    }

    if (request.method === "GET" && url.pathname === "/reset-password") {
      try {
        const token = cookieValue(request, "rpc_password_reset");
        const tokenValid = token ? await hasValidPasswordResetToken(token, env) : false;
        return passwordResetPage(tokenValid);
      } catch (error) {
        console.error("Password reset page failed", error);
        return json({ error: "Internal server error" }, 500);
      }
    }

    const isAppPage =
      request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html");
    if (isAppPage) {
      const authenticated = env.AUTH_SIGNING_KEY
        ? await hasSession(request, env.AUTH_SIGNING_KEY)
        : false;
      if (!authenticated) {
        const passwordStage = cookieValue(request, "rpc_password_stage");
        const passwordAccepted = Boolean(
          passwordStage &&
            env.AUTH_SIGNING_KEY &&
            (await verifySignedToken(passwordStage, "password", env.AUTH_SIGNING_KEY)),
        );
        return loginPage(passwordAccepted);
      }
      const asset = await env.ASSETS.fetch(request);
      const headers = new Headers(asset.headers);
      headers.set("Cache-Control", "no-store");
      headers.set("X-Content-Type-Options", "nosniff");
      return new Response(asset.body, { status: asset.status, headers });
    }

    if (!env.API_TOKEN || !env.AUTH_SIGNING_KEY) {
      return json({ error: "Server authentication is not fully configured" }, 503);
    }
    const authorized = await isAuthorized(request, env);
    if (!authorized) {
      return json({ error: "Unauthorized" }, 401);
    }

    try {
      if (request.method === "GET" && url.pathname === "/api/status") {
        return await getStatus(request, env);
      }
      if (request.method === "POST" && url.pathname === "/api/command") {
        return await setCommand(request, env);
      }
      if (request.method === "GET" && url.pathname === "/api/poll") {
        return await pollAgent(request, env);
      }
      if (request.method === "POST" && url.pathname === "/api/ack") {
        return await acknowledge(request, env);
      }
      return json({ error: "Not found" }, 404);
    } catch (error) {
      console.error("API request failed", error);
      return json({ error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
