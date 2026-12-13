const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}
function fail(message, status = 400) {
  return json({ ok: false, error: message }, status);
}
function now() {
  return new Date().toISOString();
}
function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromB64url(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4);
  const raw = atob(b64);
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: encoder.encode(salt), iterations: 120000, hash: "SHA-256" },
    key, 256
  );
  return b64url(new Uint8Array(bits));
}
async function signToken(payload, secret) {
  const head = b64url(encoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(encoder.encode(JSON.stringify(payload)));
  const input = `${head}.${body}`;
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(input));
  return `${input}.${b64url(new Uint8Array(sig))}`;
}
async function verifyToken(token, secret) {
  try {
    const [head, body, signature] = token.split(".");
    if (!head || !body || !signature) return null;
    const input = `${head}.${body}`;
    const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("HMAC", key, fromB64url(signature), encoder.encode(input));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromB64url(body)));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}
async function readJson(request) {
  const type = request.headers.get("content-type") || "";
  if (!type.includes("application/json")) throw new Error("درخواست باید JSON باشد.");
  const raw = await request.text();
  if (raw.length > 64000) throw new Error("حجم درخواست بیش از حد مجاز است.");
  return JSON.parse(raw || "{}");
}
function bearer(request) {
  const value = request.headers.get("authorization") || "";
  return value.startsWith("Bearer ") ? value.slice(7) : "";
}
async function platformAuth(request, env) {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32) {
    return { error: "تنظیمات امنیتی سرور کامل نیست.", status: 503 };
  }
  const token = await verifyToken(bearer(request), env.JWT_SECRET);
  if (!token?.platformSub || !token?.platformSid) {
    return { error: "ابتدا وارد حساب ادمین اصلی شوید.", status: 401 };
  }
  const account = await env.DB.prepare(
    "SELECT id, username, display_name AS displayName, is_active AS isActive FROM platform_admin_accounts WHERE id = ?"
  ).bind(token.platformSub).first();
  if (!account || !account.isActive) return { error: "حساب ادمین اصلی فعال نیست.", status: 401 };
  const session = await env.DB.prepare(
    "SELECT id FROM platform_admin_sessions WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND expires_at > ?"
  ).bind(token.platformSid, account.id, now()).first();
  if (!session) return { error: "نشست شما پایان یافته است؛ دوباره وارد شوید.", status: 401 };
  await env.DB.prepare("UPDATE platform_admin_sessions SET last_seen_at = ? WHERE id = ?")
    .bind(now(), token.platformSid).run();
  return { account, sessionId: token.platformSid };
}
async function auditPlatform(env, accountId, action, targetId, detail = "") {
  await env.DB.prepare(
    "INSERT INTO audit_logs (id, actor_id, action, target_type, target_id, detail, created_at) VALUES (?, NULL, ?, ?, ?, ?, ?)"
  ).bind(crypto.randomUUID(), action, "platform_admin", targetId || null, `${accountId}: ${detail}`.slice(0, 500), now()).run();
}

/**
 * Handles only /api/platform-auth/* and /api/platform/* routes.
 * Returns null for all other paths so the existing school-admin API is untouched.
 */
export async function handlePlatformAdmin(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method;

  if (!path.startsWith("/api/platform-auth/") && !path.startsWith("/api/platform/")) return null;
  if (!env.DB) return fail("اتصال دیتابیس تنظیم نشده است.", 503);

  if (method === "POST" && path === "/api/platform-auth/setup") {
    if (!env.PLATFORM_ADMIN_SETUP_KEY) return fail("کلید راه‌اندازی ادمین اصلی تنظیم نشده است.", 503);
    if (request.headers.get("x-setup-key") !== env.PLATFORM_ADMIN_SETUP_KEY) return fail("دسترسی غیرمجاز.", 403);
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM platform_admin_accounts").first();
    if (Number(count?.n || 0) > 0) return fail("حساب ادمین اصلی قبلاً ساخته شده است.", 409);

    const body = await readJson(request);
    const password = String(body.password || "");
    if (password.length < 10) return fail("رمز عبور باید حداقل ۱۰ نویسه باشد.");
    const id = crypto.randomUUID();
    const salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await passwordHash(password, salt);
    await env.DB.prepare(
      "INSERT INTO platform_admin_accounts (id, account_type, username, display_name, password_hash, password_salt, is_active, created_at) VALUES (?, 'platform_admin', 'PlatformAdmin', 'ادمین اصلی برنامه', ?, ?, 1, ?)"
    ).bind(id, hash, salt, now()).run();
    await auditPlatform(env, id, "platform_admin_setup", id);
    return json({ ok: true, message: "حساب ادمین اصلی ساخته شد." }, 201);
  }

  if (method === "POST" && path === "/api/platform-auth/login") {
    const body = await readJson(request);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    if (username.toLowerCase() !== "platformadmin" || !password) return fail("نام کاربری یا رمز عبور نادرست است.", 401);
    const account = await env.DB.prepare(
      "SELECT id, username, display_name AS displayName, password_hash AS passwordHash, password_salt AS passwordSalt, is_active AS isActive FROM platform_admin_accounts WHERE username = 'PlatformAdmin' COLLATE NOCASE"
    ).first();
    if (!account || !account.isActive) return fail("نام کاربری یا رمز عبور نادرست است.", 401);
    const candidate = await passwordHash(password, account.passwordSalt);
    if (candidate !== account.passwordHash) return fail("نام کاربری یا رمز عبور نادرست است.", 401);

    const ttl = Math.max(900, Math.min(2592000, Number(env.TOKEN_TTL_SECONDS || 604800)));
    const issued = Math.floor(Date.now() / 1000);
    const expiresAt = new Date((issued + ttl) * 1000).toISOString();
    const sessionId = crypto.randomUUID();
    const deviceId = String(body.deviceId || crypto.randomUUID()).slice(0, 100);
    const deviceName = String(body.deviceName || "دستگاه ناشناس").trim().slice(0, 80) || "دستگاه ناشناس";
    await env.DB.prepare(
      "INSERT INTO platform_admin_sessions (id, account_id, device_id, device_name, created_at, last_seen_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)"
    ).bind(sessionId, account.id, deviceId, deviceName, now(), now(), expiresAt).run();
    const token = await signToken(
      { platformSub: account.id, platformSid: sessionId, iat: issued, exp: issued + ttl },
      env.JWT_SECRET
    );
    await env.DB.prepare("UPDATE platform_admin_accounts SET last_login_at = ? WHERE id = ?")
      .bind(now(), account.id).run();
    return json({ ok: true, token, expiresIn: ttl, user: { id: account.id, username: "PlatformAdmin", displayName: "ادمین اصلی برنامه", role: "platform_admin" } });
  }

  if (path.startsWith("/api/platform-auth/") || path.startsWith("/api/platform/")) {
    const session = await platformAuth(request, env);
    if (session.error) return fail(session.error, session.status);
    const admin = session.account;

    if (method === "GET" && path === "/api/platform-auth/me") {
      return json({ ok: true, user: { id: admin.id, username: "PlatformAdmin", displayName: "ادمین اصلی برنامه", role: "platform_admin" } });
    }
    if (method === "POST" && path === "/api/platform-auth/logout") {
      await env.DB.prepare("UPDATE platform_admin_sessions SET revoked_at = ? WHERE id = ? AND account_id = ?")
        .bind(now(), session.sessionId, admin.id).run();
      return json({ ok: true });
    }
    if (method === "GET" && path === "/api/platform/students") {
      const includeArchived = url.searchParams.get("includeArchived") === "1";
      const q = String(url.searchParams.get("q") || "").trim().slice(0, 50);
      const rows = await env.DB.prepare(
        `SELECT id, username, display_name AS displayName, is_active AS isActive,
          created_at AS createdAt, deleted_at AS deletedAt
         FROM users
         WHERE role = 'student'
           AND (? = 1 OR deleted_at IS NULL)
           AND (? = '' OR display_name LIKE ?)
         ORDER BY CASE WHEN deleted_at IS NULL THEN 0 ELSE 1 END, display_name
         LIMIT 500`
      ).bind(includeArchived ? 1 : 0, q, `%${q}%`).all();
      return json({ ok: true, students: rows.results || [] });
    }
    if (method === "DELETE" && /^\/api\/platform\/students\/[^/]+$/.test(path)) {
      const studentId = path.split("/")[4];
      const student = await env.DB.prepare(
        "SELECT id FROM users WHERE id = ? AND role = 'student' AND deleted_at IS NULL"
      ).bind(studentId).first();
      if (!student) return fail("دانش‌آموز فعال پیدا نشد.", 404);
      await env.DB.prepare(
        "UPDATE users SET is_active = 0, deleted_at = ?, deleted_by_platform_admin_id = ? WHERE id = ? AND role = 'student' AND deleted_at IS NULL"
      ).bind(now(), admin.id, studentId).run();
      await env.DB.prepare(
        "UPDATE device_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL"
      ).bind(now(), studentId).run();
      await auditPlatform(env, admin.id, "archive_student", studentId, "soft-delete");
      return json({ ok: true, message: "حساب دانش‌آموز بایگانی شد و قابل بازیابی است." });
    }
    if (method === "POST" && /^\/api\/platform\/students\/[^/]+\/restore$/.test(path)) {
      const studentId = path.split("/")[4];
      const result = await env.DB.prepare(
        "UPDATE users SET is_active = 1, deleted_at = NULL, deleted_by_platform_admin_id = NULL WHERE id = ? AND role = 'student' AND deleted_at IS NOT NULL"
      ).bind(studentId).run();
      if (!result.meta.changes) return fail("حساب بایگانی‌شده پیدا نشد.", 404);
      await auditPlatform(env, admin.id, "restore_student", studentId);
      return json({ ok: true, message: "حساب دانش‌آموز بازیابی شد." });
    }
    if (method === "POST" && /^\/api\/platform\/students\/[^/]+\/recover-access$/.test(path)) {
      const studentId = path.split("/")[4];
      const student = await env.DB.prepare(
        "SELECT id, national_id_hash FROM users WHERE id = ? AND role = 'student'"
      ).bind(studentId).first();
      if (!student) return fail("دانش‌آموز پیدا نشد.", 404);
      await env.DB.prepare(
        "UPDATE users SET is_active = 1, deleted_at = NULL, deleted_by_platform_admin_id = NULL, optional_password_hash = NULL, optional_password_salt = NULL WHERE id = ? AND role = 'student'"
      ).bind(studentId).run();
      await env.DB.prepare(
        "UPDATE device_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL"
      ).bind(now(), studentId).run();
      if (student.national_id_hash) {
        await env.DB.prepare("DELETE FROM student_login_attempts WHERE national_id_hash = ?")
          .bind(student.national_id_hash).run();
      }
      await auditPlatform(env, admin.id, "recover_student_access", studentId, "national-id-login-reset");
      return json({ ok: true, message: "دسترسی ورود بازیابی شد؛ دانش‌آموز باید با کد ملی وارد شود." });
    }
    if (method === "GET" && path === "/api/platform/announcements") {
      const rows = await env.DB.prepare(
        "SELECT id, title, body, created_at AS createdAt FROM platform_announcements WHERE is_active = 1 ORDER BY created_at DESC LIMIT 100"
      ).all();
      return json({ ok: true, announcements: rows.results || [] });
    }
    if (method === "POST" && path === "/api/platform/announcements") {
      const body = await readJson(request);
      const title = String(body.title || "").trim();
      const content = String(body.body || "").trim();
      if (title.length < 2 || title.length > 100 || !content || content.length > 5000) {
        return fail("عنوان یا متن اطلاعیه نامعتبر است.");
      }
      const id = crypto.randomUUID();
      await env.DB.prepare(
        "INSERT INTO platform_announcements (id, title, body, platform_admin_id, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)"
      ).bind(id, title, content, admin.id, now()).run();
      await auditPlatform(env, admin.id, "publish_platform_announcement", id, title);
      return json({ ok: true, id }, 201);
    }
  }

  return fail("مسیر ادمین اصلی پیدا نشد.", 404);
                                              }
