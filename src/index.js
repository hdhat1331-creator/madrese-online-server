import { handlePlatformAdmin } from "./platform-admin.js";

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

const encoder = new TextEncoder();
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const ROLES = new Set(["admin", "teacher", "student"]);
const NATIONAL_ID_RE = /^\d{10}$/;

async function hmacDigest(value, secret) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const out = await crypto.subtle.sign("HMAC", key, encoder.encode(value));
  return b64url(new Uint8Array(out));
}
function normalizeDigits(value) { return String(value || "").replace(/[۰-۹]/g, d => "۰۱۲۳۴۵۶۷۸۹".indexOf(d)).replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d)); }

function response(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...extra },
  });
}
function fail(message, status = 400) {
  return response({ ok: false, error: message }, status);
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
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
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
  } catch { return null; }
}
async function readJson(request) {
  const type = request.headers.get("content-type") || "";
  if (!type.includes("application/json")) throw new Error("درخواست باید JSON باشد.");
  const text = await request.text();
  if (text.length > 64_000) throw new Error("حجم درخواست بیش از حد مجاز است.");
  return JSON.parse(text || "{}");
}
function getBearer(request) {
  const h = request.headers.get("authorization") || "";
  return h.startsWith("Bearer ") ? h.slice(7) : "";
}
async function auth(request, env) {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32) return { error: "تنظیمات امنیتی سرور کامل نیست.", status: 503 };
  const payload = await verifyToken(getBearer(request), env.JWT_SECRET);
  if (!payload?.sub) return { error: "ابتدا وارد حساب شوید.", status: 401 };
  const user = await env.DB.prepare(
    "SELECT id, username, display_name, role, is_active FROM users WHERE id = ?"
  ).bind(payload.sub).first();
  if (!user || !user.is_active) return { error: "حساب کاربری فعال نیست.", status: 401 };
  // All authenticated API calls require a server-side session. This intentionally
  // invalidates legacy stateless JWTs after this update so revoked devices cannot
  // keep using an older token.
  if (!payload.sid) return { error: "نشست ورود شما قدیمی است. دوباره وارد شوید.", status: 401 };
  const activeSession = await env.DB.prepare(
    "SELECT id FROM device_sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?"
  ).bind(payload.sid, user.id, now()).first();
  if (!activeSession) return { error: "این دستگاه از حساب خارج شده است. دوباره وارد شوید.", status: 401 };
  await env.DB.prepare("UPDATE device_sessions SET last_seen_at = ? WHERE id = ?").bind(now(),payload.sid).run();
  return { user, sessionId: payload.sid };
}
function requireRole(user, roles) {
  return roles.includes(user.role);
}
async function audit(env, actorId, action, targetType, targetId, detail = "") {
  await env.DB.prepare(
    "INSERT INTO audit_logs (id, actor_id, action, target_type, target_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
  ).bind(crypto.randomUUID(), actorId, action, targetType, targetId || null, detail.slice(0, 500), now()).run();
}
async function ensureRoomMember(env, roomId, userId) {
  return env.DB.prepare(
    "SELECT 1 AS ok FROM room_members WHERE room_id = ? AND user_id = ?"
  ).bind(roomId, userId).first();
}
async function studentLoginBlocked(env, digest) {
  const row = await env.DB.prepare("SELECT attempts,window_started_at AS windowStartedAt,locked_until AS lockedUntil FROM student_login_attempts WHERE national_id_hash=?").bind(digest).first();
  if (row?.lockedUntil && row.lockedUntil > now()) return true;
  return false;
}
async function recordStudentLoginFailure(env, digest) {
  const row = await env.DB.prepare("SELECT attempts,window_started_at AS windowStartedAt FROM student_login_attempts WHERE national_id_hash=?").bind(digest).first();
  const current = Date.now(), started = row?.windowStartedAt ? Date.parse(row.windowStartedAt) : 0;
  let attempts = row && current-started < 15*60*1000 ? Number(row.attempts)+1 : 1;
  const windowStartedAt = row && current-started < 15*60*1000 ? row.windowStartedAt : now();
  const lockedUntil = attempts >= 5 ? new Date(current+15*60*1000).toISOString() : null;
  await env.DB.prepare(`INSERT INTO student_login_attempts(national_id_hash,attempts,window_started_at,locked_until) VALUES(?,?,?,?)
    ON CONFLICT(national_id_hash) DO UPDATE SET attempts=excluded.attempts,window_started_at=excluded.window_started_at,locked_until=excluded.locked_until`)
    .bind(digest,attempts,windowStartedAt,lockedUntil).run();
}

async function createDeviceSession(env, user, request, body) {
  const ttl = Math.max(900, Math.min(2592000, Number(env.TOKEN_TTL_SECONDS || 604800)));
  const issued = Math.floor(Date.now() / 1000), expires = new Date((issued + ttl) * 1000).toISOString();
  const id = crypto.randomUUID();
  const deviceId = String(body.deviceId || crypto.randomUUID()).slice(0, 100);
  const deviceName = String(body.deviceName || "دستگاه ناشناس").trim().slice(0, 80) || "دستگاه ناشناس";
  // Clear an expired/revoked primary slot, and replace an older session from
  // this same app installation instead of showing duplicate device entries.
  await env.DB.prepare(`UPDATE device_sessions SET is_primary = 0
    WHERE user_id = ? AND is_primary = 1 AND (revoked_at IS NOT NULL OR expires_at <= ?)`)
    .bind(user.id, now()).run();
  await env.DB.prepare(`UPDATE device_sessions SET revoked_at = ?
    WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL`)
    .bind(now(), user.id, deviceId).run();
  await env.DB.prepare(`INSERT INTO device_sessions
    (id,user_id,device_id,device_name,is_primary,created_at,last_seen_at,expires_at,revoked_at)
    VALUES (?,?,?,?,0,?,?,?,NULL)`)
    .bind(id,user.id,deviceId,deviceName,now(),now(),expires).run();
  // Conditional promotion avoids two simultaneous first logins both becoming primary.
  await env.DB.prepare(`UPDATE device_sessions SET is_primary=1 WHERE id=? AND user_id=?
    AND NOT EXISTS (SELECT 1 FROM device_sessions WHERE user_id=? AND is_primary=1 AND revoked_at IS NULL AND id<>?)`)
    .bind(id,user.id,user.id,id).run();
  const primaryRow = await env.DB.prepare("SELECT is_primary FROM device_sessions WHERE id=?").bind(id).first();
  const token = await signToken({ sub:user.id, role:user.role, sid:id, iat:issued, exp:issued+ttl }, env.JWT_SECRET);
  return { token, expiresIn:ttl, sessionId:id, isPrimary:!!primaryRow?.is_primary };
}

async function route(request, env) {
  if (!env.DB) return fail("اتصال دیتابیس تنظیم نشده است.", 503);
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method;

  if (method === "GET" && path === "/") {
    return response({ service: "Madrese Online", status: "ok", environment: env.APP_ENV || "unknown" });
  }
  if (method === "GET" && path === "/api/health") {
    try {
      await env.DB.prepare("SELECT 1 AS ok").first();
      return response({ service: "Madrese Online", database: "connected" });
    } catch { return fail("اتصال دیتابیس برقرار نیست.", 503); }
  }

  // Independent platform-admin authentication must run before school auth.
  const platformResult = await handlePlatformAdmin(request, env);
  if (platformResult) return platformResult;

  if (method === "POST" && path === "/api/auth/setup-admin") {
    if (!env.ADMIN_SETUP_KEY) return fail("کلید راه‌اندازی مدیر تنظیم نشده است.", 503);
    const body = await readJson(request);
    if (request.headers.get("x-setup-key") !== env.ADMIN_SETUP_KEY) return fail("دسترسی غیرمجاز.", 403);
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").first();
    if (Number(count?.n || 0) > 0) return fail("حساب مدیر قبلاً ساخته شده است.", 409);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    const displayName = String(body.displayName || "مدیر سامانه").trim();
    if (!USERNAME_RE.test(username)) return fail("نام کاربری باید ۳ تا ۳۲ نویسه انگلیسی یا عددی باشد.");
    if (password.length < 10) return fail("رمز عبور باید حداقل ۱۰ نویسه باشد.");
    const id = crypto.randomUUID(), salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await passwordHash(password, salt);
    await env.DB.prepare(
      "INSERT INTO users (id, username, display_name, password_hash, password_salt, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, 'admin', 1, ?)"
    ).bind(id, username, displayName, hash, salt, now()).run();
    await audit(env, id, "setup_admin", "user", id);
    return response({ ok: true, message: "حساب مدیر ساخته شد." }, 201);
  }

  if (method === "POST" && path === "/api/auth/login") {
    const body = await readJson(request);
    const studentMode = body.nationalId !== undefined;
    let user;
    if (studentMode) {
      if (!env.NATIONAL_ID_SECRET || env.NATIONAL_ID_SECRET.length < 32) return fail("تنظیمات امن ورود دانش‌آموز کامل نیست.", 503);
      const nationalId = normalizeDigits(body.nationalId).trim();
      if (!NATIONAL_ID_RE.test(nationalId)) return fail("کد ملی باید ۱۰ رقم باشد.");
      const digest = await hmacDigest(nationalId, env.NATIONAL_ID_SECRET);
      if (await studentLoginBlocked(env,digest)) return fail("به‌دلیل تلاش‌های ناموفق، ورود این کد ملی تا ۱۵ دقیقه محدود شده است.",429);
      user = await env.DB.prepare(`SELECT id,username,display_name,password_hash,password_salt,optional_password_hash,optional_password_salt,role,is_active
        FROM users WHERE national_id_hash = ? AND role = 'student'`).bind(digest).first();
      if (!user || !user.is_active) { await recordStudentLoginFailure(env,digest); return fail("کد ملی یا رمز ورود نادرست است.", 401); }
      const membership = await env.DB.prepare("SELECT 1 AS ok FROM room_members WHERE user_id = ? LIMIT 1").bind(user.id).first();
      if (!membership) return fail("برای این دانش‌آموز هنوز کلاسی ثبت نشده است.", 403);
      if (user.optional_password_hash) {
        const extra = String(body.password || "");
        if (!/^[a-zA-Z]{8,17}$/.test(extra)) return fail("رمز ورود این حساب را وارد کنید.", 401);
        const candidate = await passwordHash(extra, user.optional_password_salt);
        if (candidate !== user.optional_password_hash) { await recordStudentLoginFailure(env,digest); return fail("کد ملی یا رمز ورود نادرست است.", 401); }
      }
      await env.DB.prepare("DELETE FROM student_login_attempts WHERE national_id_hash=?").bind(digest).run();
    } else {
      const username = String(body.username || "").trim();
      const password = String(body.password || "");
      if (!username || !password) return fail("نام کاربری و رمز عبور الزامی است.");
      user = await env.DB.prepare(
        "SELECT id, username, display_name, password_hash, password_salt, role, is_active FROM users WHERE username = ? COLLATE NOCASE"
      ).bind(username).first();
      if (!user || !user.is_active) return fail("نام کاربری یا رمز عبور نادرست است.", 401);
      if (user.role === "student") return fail("دانش‌آموزان باید با کد ملی وارد شوند.", 401);
      const candidate = await passwordHash(password, user.password_salt);
      if (candidate !== user.password_hash) return fail("نام کاربری یا رمز عبور نادرست است.", 401);
    }
    const device = await createDeviceSession(env, user, request, body);
    await env.DB.prepare("UPDATE users SET last_login_at = ? WHERE id = ?").bind(now(), user.id).run();
    return response({ ok: true, ...device, user: { id:user.id, username:user.username, displayName:user.display_name, role:user.role } });
  }

  const session = await auth(request, env);
  if (session.error) return fail(session.error, session.status);
  const me = session.user;

  if (method === "POST" && path === "/api/auth/logout") {
    if (session.sessionId) await env.DB.prepare("UPDATE device_sessions SET revoked_at=? WHERE id=? AND user_id=?").bind(now(),session.sessionId,me.id).run();
    return response({ ok:true });
  }

  if (method === "GET" && path === "/api/me") {
    return response({ ok: true, user: { id: me.id, username: me.username, displayName: me.display_name, role: me.role } });
  }

  if (method === "POST" && path === "/api/profile/optional-password") {
    if (me.role !== "student") return fail("این قابلیت فقط برای حساب دانش‌آموز است.", 403);
    const body = await readJson(request), password = String(body.password || "");
    if (password && !/^[a-zA-Z]{8,17}$/.test(password)) return fail("رمز باید ۸ تا ۱۷ حرف انگلیسی باشد.");
    if (!password) {
      await env.DB.prepare("UPDATE users SET optional_password_hash = NULL, optional_password_salt = NULL WHERE id = ?").bind(me.id).run();
    } else {
      const salt = b64url(crypto.getRandomValues(new Uint8Array(16))), hash = await passwordHash(password, salt);
      await env.DB.prepare("UPDATE users SET optional_password_hash = ?, optional_password_salt = ? WHERE id = ?").bind(hash,salt,me.id).run();
    }
    return response({ ok:true, enabled:!!password });
  }

  if (method === "GET" && path === "/api/profile/devices") {
    const rows = await env.DB.prepare(`SELECT id,device_id AS deviceId,device_name AS deviceName,is_primary AS isPrimary,
      created_at AS createdAt,last_seen_at AS lastSeenAt,expires_at AS expiresAt
      FROM device_sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY is_primary DESC, last_seen_at DESC`).bind(me.id,now()).all();
    return response({ ok:true, devices:rows.results || [] });
  }

  if (method === "DELETE" && /^\/api\/profile\/devices\/[^/]+$/.test(path)) {
    const id = path.split("/")[4];
    const target = await env.DB.prepare("SELECT id,is_primary FROM device_sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL").bind(id,me.id).first();
    if (!target) return fail("دستگاه پیدا نشد.",404);
    const own = await env.DB.prepare("SELECT is_primary FROM device_sessions WHERE id = ? AND user_id = ?").bind(session.sessionId,me.id).first();
    if (!own?.is_primary) return fail("فقط دستگاه اصلی اجازه خروج‌دادن دستگاه‌های دیگر را دارد.",403);
    if (target.is_primary) return fail("دستگاه اصلی از این بخش قابل حذف نیست.");
    await env.DB.prepare("UPDATE device_sessions SET revoked_at = ? WHERE id = ? AND user_id = ?").bind(now(),id,me.id).run();
    return response({ ok:true });
  }

  if (method === "POST" && /^\/api\/users\/[^/]+\/devices\/recover$/.test(path)) {
    if (me.role !== "admin") return fail("فقط مدیر مدرسه می‌تواند بازیابی کند.",403);
    const userId = path.split("/")[3];
    const target = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND role = 'student'").bind(userId).first();
    if (!target) return fail("دانش‌آموز پیدا نشد.",404);
    await env.DB.prepare("UPDATE device_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now(),userId).run();
    await audit(env,me.id,"recover_primary_device","user",userId);
    return response({ ok:true, message:"دستگاه‌های قبلی خارج شدند؛ ورود بعدی دستگاه اصلی جدید را تعیین می‌کند." });
  }

  if (method === "GET" && path === "/api/admin/people") {
    if (me.role !== "admin") return fail("فقط مدیر مدرسه دسترسی دارد.",403);
    const teachers = await env.DB.prepare("SELECT id,display_name AS displayName FROM users WHERE role='teacher' AND is_active=1 ORDER BY display_name").all();
    const students = await env.DB.prepare("SELECT id,display_name AS displayName FROM users WHERE role='student' AND is_active=1 ORDER BY display_name").all();
    return response({ ok:true, teachers:teachers.results || [], students:students.results || [] });
  }

  if (method === "GET" && /^\/api\/rooms\/[^/]+\/whiteboard$/.test(path)) {
    const roomId = path.split("/")[3];
    const roomExists = await env.DB.prepare("SELECT id FROM rooms WHERE id = ? AND is_active = 1").bind(roomId).first();
    if (!roomExists) return fail("کلاس پیدا نشد.",404);
    if (!(await ensureRoomMember(env,roomId,me.id)) && !["admin","teacher"].includes(me.role)) return fail("عضو این کلاس نیستید.",403);
    const board = await env.DB.prepare("SELECT content,updated_at AS updatedAt,updated_by AS updatedBy FROM whiteboards WHERE room_id = ?").bind(roomId).first();
    return response({ ok:true, board:board || {content:"[]",updatedAt:null,updatedBy:null} });
  }

  if (method === "PUT" && /^\/api\/rooms\/[^/]+\/whiteboard$/.test(path)) {
    if (!requireRole(me,["admin","teacher"])) return fail("فقط معلم یا مدیر می‌تواند تخته را تغییر دهد.",403);
    const roomId = path.split("/")[3], body = await readJson(request), content = String(body.content || "[]");
    if (content.length > 200000) return fail("محتوای تخته بیش از حد بزرگ است.");
    let parsedBoard;
    try { parsedBoard = JSON.parse(content); } catch { return fail("محتوای تخته معتبر نیست."); }
    if (!Array.isArray(parsedBoard)) return fail("محتوای تخته باید فهرست ترسیم‌ها باشد.");
    const roomExists = await env.DB.prepare("SELECT id FROM rooms WHERE id = ? AND is_active = 1").bind(roomId).first();
    if (!roomExists) return fail("کلاس پیدا نشد.", 404);
    await env.DB.prepare(`INSERT INTO whiteboards(room_id,content,updated_at,updated_by) VALUES(?,?,?,?)
      ON CONFLICT(room_id) DO UPDATE SET content=excluded.content,updated_at=excluded.updated_at,updated_by=excluded.updated_by`)
      .bind(roomId,content,now(),me.id).run();
    return response({ ok:true,updatedAt:now() });
  }

  if (method === "GET" && path === "/api/users") {
    if (!requireRole(me, ["admin", "teacher"])) return fail("دسترسی غیرمجاز.", 403);
    const q = String(url.searchParams.get("q") || "").trim().slice(0, 50);
    const rows = await env.DB.prepare(
      "SELECT id, username, display_name AS displayName, role, is_active AS isActive, created_at AS createdAt FROM users WHERE (? = '' OR username LIKE ? OR display_name LIKE ?) ORDER BY created_at DESC LIMIT 200"
    ).bind(q, `%${q}%`, `%${q}%`).all();
    return response({ ok: true, users: rows.results || [] });
  }

  if (method === "POST" && path === "/api/users") {
    if (me.role !== "admin") return fail("فقط مدیر می‌تواند کاربر ایجاد کند.", 403);
    const body = await readJson(request);
    let username = String(body.username || "").trim();
    const displayName = String(body.displayName || "").trim();
    const password = String(body.password || "");
    const role = String(body.role || "");
    if (displayName.length < 2 || displayName.length > 40) return fail("نام نمایشی باید بین ۲ تا ۴۰ نویسه باشد.");
    if (!["teacher", "student"].includes(role)) return fail("نقش کاربر نامعتبر است.");
    if (role === "teacher" && (!USERNAME_RE.test(username) || password.length < 10)) return fail("برای معلم نام کاربری معتبر و رمز حداقل ۱۰ نویسه لازم است.");
    let nationalDigest = null;
    let assignedRoomIds = [];
    if (role === "student") {
      if (!env.NATIONAL_ID_SECRET || env.NATIONAL_ID_SECRET.length < 32) return fail("تنظیمات امن کد ملی سرور کامل نیست.",503);
      const nationalId = normalizeDigits(body.nationalId).trim();
      if (!NATIONAL_ID_RE.test(nationalId)) return fail("کد ملی دانش‌آموز باید ۱۰ رقم باشد.");
      nationalDigest = await hmacDigest(nationalId,env.NATIONAL_ID_SECRET);
      assignedRoomIds = Array.isArray(body.roomIds) ? [...new Set(body.roomIds.map(x=>String(x).slice(0,100)))] : [];
      if (!assignedRoomIds.length) return fail("دانش‌آموز باید حداقل عضو یک کلاس باشد.");
      for (const roomId of assignedRoomIds) {
        const roomExists = await env.DB.prepare("SELECT id FROM rooms WHERE id = ? AND is_active = 1").bind(roomId).first();
        if (!roomExists) return fail("یکی از کلاس‌های انتخاب‌شده معتبر نیست.");
      }
      username = `student_${crypto.randomUUID()}`;
      if (password && !/^[a-zA-Z]{8,17}$/.test(password)) return fail("رمز اختیاری باید ۸ تا ۱۷ حرف انگلیسی باشد.");
    }
    const id = crypto.randomUUID(), salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const hash = role === "teacher" ? await passwordHash(password,salt) : "!student-login-by-national-id!";
    let optionalHash = null, optionalSalt = null;
    if (role === "student" && password) { optionalSalt=b64url(crypto.getRandomValues(new Uint8Array(16))); optionalHash=await passwordHash(password,optionalSalt); }
    try {
      await env.DB.prepare(`INSERT INTO users (id,username,display_name,password_hash,password_salt,role,is_active,created_at,national_id_hash,optional_password_hash,optional_password_salt)
        VALUES (?,?,?,?,?,?,1,?,?,?,?)`).bind(id,username,displayName,hash,salt,role,now(),nationalDigest,optionalHash,optionalSalt).run();
    } catch { return fail(role === "student" ? "این کد ملی قبلاً ثبت شده است." : "این نام کاربری قبلاً استفاده شده است.",409); }
    for (const roomId of assignedRoomIds) {
      await env.DB.prepare("INSERT OR IGNORE INTO room_members(room_id,user_id,joined_at) VALUES(?,?,?)").bind(roomId,id,now()).run();
    }
    await audit(env, me.id, "create_user", "user", id, role);
    return response({ ok:true, user:{ id, username: role === "student" ? null : username, displayName, role } },201);
  }

  if (method === "PATCH" && /^\/api\/users\/[^/]+\/student-access$/.test(path)) {
    if (me.role !== "admin") return fail("فقط مدیر می‌تواند اطلاعات ورود دانش‌آموز را تنظیم کند.", 403);
    if (!env.NATIONAL_ID_SECRET || env.NATIONAL_ID_SECRET.length < 32) return fail("تنظیمات امن کد ملی سرور کامل نیست.", 503);
    const userId = path.split("/")[3];
    const target = await env.DB.prepare("SELECT id, role FROM users WHERE id = ? AND is_active = 1").bind(userId).first();
    if (!target || target.role !== "student") return fail("دانش‌آموز فعال پیدا نشد.", 404);
    const body = await readJson(request);
    const nationalId = normalizeDigits(body.nationalId).trim();
    if (!NATIONAL_ID_RE.test(nationalId)) return fail("کد ملی باید ۱۰ رقم باشد.");
    const digest = await hmacDigest(nationalId, env.NATIONAL_ID_SECRET);
    const duplicate = await env.DB.prepare("SELECT id FROM users WHERE national_id_hash = ? AND id <> ?").bind(digest, userId).first();
    if (duplicate) return fail("این کد ملی قبلاً برای حساب دیگری ثبت شده است.", 409);
    const roomIds = Array.isArray(body.roomIds) ? [...new Set(body.roomIds.map(x => String(x).slice(0, 100)))] : [];
    if (roomIds.length) {
      for (const roomId of roomIds) {
        const roomExists = await env.DB.prepare("SELECT id FROM rooms WHERE id = ? AND is_active = 1").bind(roomId).first();
        if (!roomExists) return fail("یکی از کلاس‌های انتخاب‌شده معتبر نیست.");
      }
    }
    if (body.optionalPassword !== undefined) {
      let optionalHash = null, optionalSalt = null;
      if (body.optionalPassword) {
        const optionalPassword = String(body.optionalPassword);
        if (!/^[a-zA-Z]{8,17}$/.test(optionalPassword)) return fail("رمز اختیاری باید ۸ تا ۱۷ حرف انگلیسی باشد.");
        optionalSalt = b64url(crypto.getRandomValues(new Uint8Array(16)));
        optionalHash = await passwordHash(optionalPassword, optionalSalt);
      }
      await env.DB.prepare("UPDATE users SET national_id_hash = ?, optional_password_hash = ?, optional_password_salt = ? WHERE id = ?")
        .bind(digest, optionalHash, optionalSalt, userId).run();
    } else {
      await env.DB.prepare("UPDATE users SET national_id_hash = ? WHERE id = ?").bind(digest, userId).run();
    }
    for (const roomId of roomIds) {
      await env.DB.prepare("INSERT OR IGNORE INTO room_members(room_id,user_id,joined_at) VALUES(?,?,?)").bind(roomId,userId,now()).run();
    }
    await audit(env, me.id, "set_student_access", "user", userId, roomIds.length ? `rooms:${roomIds.length}` : "national_id_updated");
    return response({ ok: true, message: "اطلاعات ورود دانش‌آموز به‌روزرسانی شد." });
  }

  if (method === "PATCH" && /^\/api\/users\/[^/]+\/status$/.test(path)) {
    if (me.role !== "admin") return fail("فقط مدیر می‌تواند وضعیت کاربر را تغییر دهد.", 403);
    const id = path.split("/")[3];
    if (id === me.id) return fail("نمی‌توانید حساب خودتان را غیرفعال کنید.");
    const body = await readJson(request);
    const active = body.isActive ? 1 : 0;
    const result = await env.DB.prepare("UPDATE users SET is_active = ? WHERE id = ?").bind(active, id).run();
    if (!result.meta.changes) return fail("کاربر پیدا نشد.", 404);
    if (!active) await env.DB.prepare("UPDATE device_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now(), id).run();
    await audit(env, me.id, "change_user_status", "user", id, String(active));
    return response({ ok: true });
  }

  if (method === "GET" && path === "/api/rooms") {
    const rows = await env.DB.prepare(
      `SELECT r.id, r.name, r.description, r.group_chat_open AS groupChatOpen,
       r.voice_chat_open AS voiceChatOpen, r.created_at AS createdAt,
       (SELECT COUNT(*) FROM room_members rm WHERE rm.room_id = r.id) AS memberCount,
       (SELECT COUNT(*) FROM room_members rm JOIN presence p ON p.user_id = rm.user_id
        WHERE rm.room_id = r.id AND p.last_seen_at >= datetime('now', '-90 seconds')) AS onlineCount
       FROM rooms r WHERE r.is_active = 1 AND (? <> 'student' OR EXISTS
       (SELECT 1 FROM room_members mine WHERE mine.room_id=r.id AND mine.user_id=?))
       ORDER BY r.sort_order, r.created_at`
    ).bind(me.role, me.id).all();
    return response({ ok: true, rooms: rows.results || [] });
  }

  if (method === "POST" && path === "/api/rooms") {
    if (me.role !== "admin") return fail("فقط مدیر می‌تواند اتاق بسازد.", 403);
    const body = await readJson(request);
    const name = String(body.name || "").trim();
    if (name.length < 2 || name.length > 60) return fail("نام اتاق باید بین ۲ تا ۶۰ نویسه باشد.");
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO rooms (id, name, description, created_by, created_at) VALUES (?, ?, ?, ?, ?)"
    ).bind(id, name, String(body.description || "").slice(0, 250), me.id, now()).run();
    await audit(env, me.id, "create_room", "room", id, name);
    return response({ ok: true, room: { id, name } }, 201);
  }

  if (method === "PATCH" && /^\/api\/rooms\/[^/]+$/.test(path)) {
    if (me.role !== "admin") return fail("فقط مدیر می‌تواند اتاق را ویرایش کند.", 403);
    const id = path.split("/")[3], body = await readJson(request);
    const fields = [], values = [];
    if (body.name !== undefined) {
      const name = String(body.name).trim();
      if (name.length < 2 || name.length > 60) return fail("نام اتاق باید بین ۲ تا ۶۰ نویسه باشد.");
      fields.push("name = ?"); values.push(name);
    }
    if (body.description !== undefined) { fields.push("description = ?"); values.push(String(body.description).slice(0,250)); }
    if (body.isActive !== undefined) { fields.push("is_active = ?"); values.push(body.isActive ? 1 : 0); }
    if (!fields.length) return fail("هیچ تغییری ارسال نشده است.");
    values.push(id);
    const result = await env.DB.prepare(`UPDATE rooms SET ${fields.join(", ")} WHERE id = ?`).bind(...values).run();
    if (!result.meta.changes) return fail("اتاق پیدا نشد.", 404);
    await audit(env, me.id, "update_room", "room", id);
    return response({ ok: true });
  }

  if (method === "POST" && /^\/api\/rooms\/[^/]+\/join$/.test(path)) {
    const roomId = path.split("/")[3];
    const room = await env.DB.prepare("SELECT id FROM rooms WHERE id = ? AND is_active = 1").bind(roomId).first();
    if (!room) return fail("اتاق پیدا نشد.", 404);
    // Students may open only rooms they were already assigned to by school staff.
    if (me.role === "student" && !(await ensureRoomMember(env, roomId, me.id))) {
      return fail("شما عضو این کلاس نیستید و امکان عضویت خودکار ندارید.", 403);
    }
    const joined = await env.DB.prepare(
      "INSERT OR IGNORE INTO room_members (room_id, user_id, joined_at) VALUES (?, ?, ?)"
    ).bind(roomId, me.id, now()).run();
    if (joined.meta.changes) {
      await env.DB.prepare(
        "INSERT INTO messages (id, room_id, sender_id, kind, body, created_at) VALUES (?, ?, NULL, 'system', ?, ?)"
      ).bind(crypto.randomUUID(), roomId, `${me.display_name} به اتاق اضافه شد.`, now()).run();
    }
    return response({ ok: true });
  }

  if (method === "GET" && /^\/api\/rooms\/[^/]+\/state$/.test(path)) {
    const roomId = path.split("/")[3];
    if (!(await ensureRoomMember(env, roomId, me.id)) && !["admin", "teacher"].includes(me.role)) return fail("عضو این کلاس نیستید.", 403);
    const room = await env.DB.prepare("SELECT id, group_chat_open AS groupChatOpen, voice_chat_open AS voiceChatOpen FROM rooms WHERE id = ? AND is_active = 1").bind(roomId).first();
    if (!room) return fail("اتاق پیدا نشد.", 404);
    return response({ ok: true, room: { groupChatOpen: !!room.groupChatOpen, voiceChatOpen: !!room.voiceChatOpen } });
  }

  if (method === "GET" && /^\/api\/rooms\/[^/]+\/messages$/.test(path)) {
    const roomId = path.split("/")[3];
    if (!(await ensureRoomMember(env, roomId, me.id)) && me.role !== "admin" && me.role !== "teacher") return fail("عضو این اتاق نیستید.", 403);
    const before = url.searchParams.get("before") || "9999-12-31T23:59:59.999Z";
    const rows = await env.DB.prepare(
      `SELECT m.id, m.kind, m.body, m.created_at AS createdAt, m.edited_at AS editedAt,
       m.sender_id AS senderId, u.display_name AS senderName, u.role AS senderRole,
       (SELECT COUNT(*) FROM message_reactions mr WHERE mr.message_id = m.id) AS reactionCount
       FROM messages m LEFT JOIN users u ON u.id = m.sender_id
       WHERE m.room_id = ? AND m.created_at < ? ORDER BY m.created_at DESC LIMIT 60`
    ).bind(roomId, before).all();
    const pin = await env.DB.prepare(
      `SELECT m.id, m.body, m.created_at AS createdAt, u.display_name AS senderName
       FROM pinned_messages pm JOIN messages m ON m.id = pm.message_id
       LEFT JOIN users u ON u.id = m.sender_id WHERE pm.room_id = ? LIMIT 1`
    ).bind(roomId).first();
    return response({ ok: true, messages: (rows.results || []).reverse(), pinnedMessage: pin || null });
  }

  if (method === "POST" && /^\/api\/rooms\/[^/]+\/messages$/.test(path)) {
    const roomId = path.split("/")[3], body = await readJson(request);
    if (!(await ensureRoomMember(env, roomId, me.id))) return fail("ابتدا باید عضو اتاق شوید.", 403);
    const room = await env.DB.prepare("SELECT id, group_chat_open AS groupChatOpen FROM rooms WHERE id = ? AND is_active = 1").bind(roomId).first();
    if (!room) return fail("اتاق پیدا نشد.", 404);
    if (me.role === "student" && !room.groupChatOpen) return fail("گفت‌وگوی این کلاس توسط معلم بسته شده است.", 403);
    const content = String(body.body || "").trim();
    if (!content || content.length > 4000) return fail("پیام باید بین ۱ تا ۴۰۰۰ نویسه باشد.");
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO messages (id, room_id, sender_id, kind, body, created_at) VALUES (?, ?, ?, 'user', ?, ?)"
    ).bind(id, roomId, me.id, content, now()).run();
    return response({ ok: true, message: { id, roomId, senderId: me.id, senderName: me.display_name, body: content, createdAt: now() } }, 201);
  }

  if (method === "PATCH" && /^\/api\/messages\/[^/]+$/.test(path)) {
    const id = path.split("/")[3], body = await readJson(request), content = String(body.body || "").trim();
    if (!content || content.length > 4000) return fail("متن پیام نامعتبر است.");
    const result = await env.DB.prepare(
      "UPDATE messages SET body = ?, edited_at = ? WHERE id = ? AND sender_id = ? AND kind = 'user'"
    ).bind(content, now(), id, me.id).run();
    if (!result.meta.changes) return fail("پیام پیدا نشد یا اجازه ویرایش آن را ندارید.", 404);
    return response({ ok: true });
  }

  if (method === "DELETE" && /^\/api\/messages\/[^/]+$/.test(path)) {
    const id = path.split("/")[3];
    const result = await env.DB.prepare(
      "DELETE FROM messages WHERE id = ? AND (sender_id = ? OR ? = 'admin')"
    ).bind(id, me.id, me.role).run();
    if (!result.meta.changes) return fail("پیام پیدا نشد یا اجازه حذف آن را ندارید.", 404);
    return response({ ok: true });
  }

  if (method === "POST" && /^\/api\/rooms\/[^/]+\/pin$/.test(path)) {
    if (!requireRole(me, ["admin", "teacher"])) return fail("فقط مدیر یا معلم می‌تواند پیام سنجاق کند.", 403);
    const roomId = path.split("/")[3], body = await readJson(request);
    const message = await env.DB.prepare("SELECT id FROM messages WHERE id = ? AND room_id = ?").bind(body.messageId, roomId).first();
    if (!message) return fail("پیام پیدا نشد.", 404);
    await env.DB.prepare("INSERT OR REPLACE INTO pinned_messages (room_id, message_id, pinned_by, pinned_at) VALUES (?, ?, ?, ?)").bind(roomId, body.messageId, me.id, now()).run();
    return response({ ok: true });
  }

  if (method === "DELETE" && /^\/api\/rooms\/[^/]+\/pin$/.test(path)) {
    if (!requireRole(me, ["admin", "teacher"])) return fail("فقط مدیر یا معلم می‌تواند سنجاق را بردارد.", 403);
    const roomId = path.split("/")[3];
    await env.DB.prepare("DELETE FROM pinned_messages WHERE room_id = ?").bind(roomId).run();
    return response({ ok: true });
  }

  if (method === "POST" && /^\/api\/messages\/[^/]+\/reactions$/.test(path)) {
    const messageId = path.split("/")[3], body = await readJson(request);
    const emoji = String(body.emoji || "");
    if (!["❤️", "👍", "👋", "😂", "🎉", "👎", "💔"].includes(emoji)) return fail("واکنش نامعتبر است.");
    const exists = await env.DB.prepare("SELECT id, room_id AS roomId FROM messages WHERE id = ?").bind(messageId).first();
    if (!exists) return fail("پیام پیدا نشد.", 404);
    if (!(await ensureRoomMember(env, exists.roomId, me.id)) && !["admin", "teacher"].includes(me.role)) return fail("عضو این کلاس نیستید.", 403);
    await env.DB.prepare("INSERT OR REPLACE INTO message_reactions (message_id, user_id, emoji, created_at) VALUES (?, ?, ?, ?)").bind(messageId, me.id, emoji, now()).run();
    return response({ ok: true });
  }

  if (method === "GET" && path === "/api/announcements") {
    const rows = await env.DB.prepare(
      `SELECT a.id, a.title, a.body, a.created_at AS createdAt, u.display_name AS authorName
       FROM announcements a JOIN users u ON u.id = a.created_by
       WHERE a.is_active = 1 ORDER BY a.created_at DESC LIMIT 100`
    ).all();
    return response({ ok: true, announcements: rows.results || [] });
  }

  if (method === "POST" && path === "/api/announcements") {
    if (!requireRole(me, ["admin", "teacher"])) return fail("فقط مدیر یا معلم می‌تواند اطلاعیه منتشر کند.", 403);
    const body = await readJson(request), title = String(body.title || "").trim(), content = String(body.body || "").trim();
    if (title.length < 2 || title.length > 100 || !content || content.length > 5000) return fail("عنوان یا متن اطلاعیه نامعتبر است.");
    const id = crypto.randomUUID();
    await env.DB.prepare("INSERT INTO announcements (id, title, body, created_by, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)").bind(id, title, content, me.id, now()).run();
    return response({ ok: true, id }, 201);
  }

  if (method === "POST" && path === "/api/presence/heartbeat") {
    await env.DB.prepare(
      "INSERT INTO presence (user_id, last_seen_at) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET last_seen_at = excluded.last_seen_at"
    ).bind(me.id, now()).run();
    return response({ ok: true, at: now() });
  }

  if (method === "PATCH" && /^\/api\/rooms\/[^/]+\/chat-state$/.test(path)) {
    if (!requireRole(me, ["admin", "teacher"])) return fail("فقط مدیر یا معلم می‌تواند وضعیت گفتگو را تغییر دهد.", 403);
    const roomId = path.split("/")[3], body = await readJson(request);
    const fields = [], values = [];
    if (typeof body.groupChatOpen === "boolean") { fields.push("group_chat_open = ?"); values.push(body.groupChatOpen ? 1 : 0); }
    if (typeof body.voiceChatOpen === "boolean") { fields.push("voice_chat_open = ?"); values.push(body.voiceChatOpen ? 1 : 0); }
    if (!fields.length) return fail("وضعیت جدید ارسال نشده است.");
    values.push(roomId);
    const result = await env.DB.prepare(`UPDATE rooms SET ${fields.join(", ")} WHERE id = ? AND is_active = 1`).bind(...values).run();
    if (!result.meta.changes) return fail("اتاق پیدا نشد.", 404);
    return response({ ok: true });
  }

  return fail("مسیر موردنظر پیدا نشد.", 404);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("origin") || "";
    const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean);
    const corsOrigin = allowed.includes(origin) ? origin : (env.APP_ENV === "test" && !allowed.length ? "*" : "");
    const cors = corsOrigin ? {
      "access-control-allow-origin": corsOrigin,
      "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type,authorization,x-setup-key",
      "access-control-max-age": "86400",
      "vary": "Origin",
    } : {};
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    try {
      const result = await route(request, env);
      const headers = new Headers(result.headers);
      for (const [k,v] of Object.entries(cors)) headers.set(k,v);
      return new Response(result.body, { status: result.status, headers });
    } catch (error) {
      console.error("Unhandled Worker error", {
        message: error instanceof Error ? error.message : String(error),
        stack: error instanceof Error ? error.stack : undefined,
        path: new URL(request.url).pathname,
        method: request.method,
      });

      const isSyntaxError = error instanceof SyntaxError;

      return new Response(JSON.stringify({
        ok: false,
        error: isSyntaxError
          ? "JSON ارسالی معتبر نیست."
          : "خطای داخلی سرور.",
      }), {
        status: isSyntaxError ? 400 : 500,
        headers: {
          ...JSON_HEADERS,
          ...cors,
        },
      });
    }
  },
};
