// NutriTrack V4 - fixed verification + password reset + role + app data server
// Run: npm install && npm start

require("dotenv").config();

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;

const codes = new Map();
const resetTokens = new Map();
const RESET_TOKEN_MS = 10 * 60 * 1000;

// ============================================================
// Role unlock code - new one-time code per access-code page visit
// ============================================================
const ROLE_CODE_RECIPIENTS = [
  "youssefokok13@gmail.com",
  "ahmedkingalagamy2@gmail.com"
];
const ROLE_CODE_LENGTH = 9;
const ROLE_CODE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const ROLE_CODE_TTL_MS = 10 * 60 * 1000;
const roleCodes = new Map();

function generateRoleCode() {
  let out = "";
  const bytes = crypto.randomBytes(ROLE_CODE_LENGTH);
  for (let i = 0; i < ROLE_CODE_LENGTH; i++) out += ROLE_CODE_ALPHABET[bytes[i] % ROLE_CODE_ALPHABET.length];
  return out;
}

const roleAttempts = new Map();
const ROLE_WINDOW_MS = 10 * 60 * 1000;
const ROLE_MAX_ATTEMPTS = 5;

const DATA_FILE = path.join(ROOT, "nutritrack-data.json");

function defaultData() {
  return { users: [], trainees: [], checkins: [], coachPlans: [], coachMessages: [] };
}

function loadData() {
  try {
    if (!fs.existsSync(DATA_FILE)) return defaultData();
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8") || "{}");
    return {
      ...defaultData(),
      ...parsed,
      users: Array.isArray(parsed.users) ? parsed.users : [],
      trainees: Array.isArray(parsed.trainees) ? parsed.trainees : [],
      checkins: Array.isArray(parsed.checkins) ? parsed.checkins : [],
      coachPlans: Array.isArray(parsed.coachPlans) ? parsed.coachPlans : [],
      coachMessages: Array.isArray(parsed.coachMessages) ? parsed.coachMessages : []
    };
  } catch (e) {
    console.error("DATA LOAD ERROR:", e);
    return defaultData();
  }
}

let appData = loadData();
let saveTimer = null;

function saveData() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      fs.writeFileSync(DATA_FILE, JSON.stringify(appData, null, 2), "utf8");
    } catch (e) {
      console.error("DATA SAVE ERROR:", e);
    }
  }, 100);
}

function json(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let s = "";
    req.on("data", chunk => {
      s += chunk;
      if (s.length > 1024 * 1024) {
        reject(new Error("Request body too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      try { resolve(JSON.parse(s || "{}")); }
      catch (e) { reject(e); }
    });
    req.on("error", reject);
  });
}

function normalizeEmail(v) { return String(v || "").trim().toLowerCase(); }
function normalizeUserName(v) { return String(v || "").trim().replace(/\s+/gu, " ").toLocaleLowerCase(); }
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
function validUserName(name) { return Array.from(String(name || "").trim()).length >= 3 && Array.from(String(name || "").trim()).length <= 11; }
function cleanUser(u) {
  if (!u) return null;
  const { passwordHash, ...safe } = u;
  return safe;
}

const COACH_OPTIONS = [
  { key: "doctor-yousef-alagamy", name: "دكتور يوسف العجمي" },
  { key: "abdo", name: "كابتن عبدو" },
  { key: "mohamed", name: "كابتن محمد" },
  { key: "yousef", name: "كابتن يوسف" },
  { key: "yousef-alagamy", name: "كابتن يوسف العجمي" }
];
const COACH_KEYS = new Set(COACH_OPTIONS.map(c => c.key));

function accountNameAvailable(name, email) {
  const n = normalizeUserName(name);
  return !appData.users.some(u =>
    normalizeEmail(u.email) !== normalizeEmail(email) &&
    normalizeUserName(u.name) === n
  );
}

function coachKeyAvailable(coachKey, email) {
  const existing = appData.users.find(u => u.role === "coach" && u.coachKey === coachKey);
  return !existing || normalizeEmail(existing.email) === normalizeEmail(email);
}

function getCoachForKey(coachKey) {
  return appData.users.find(u => u.role === "coach" && u.coachKey === coachKey) || null;
}

function findTraineeByEmail(email) {
  const n = normalizeEmail(email);
  return appData.trainees.find(t => normalizeEmail(t.accountEmail) === n) || null;
}

function roleRateLimited(ip) {
  const now = Date.now();
  let item = roleAttempts.get(ip);
  if (!item || now > item.reset) {
    item = { count: 0, reset: now + ROLE_WINDOW_MS };
    roleAttempts.set(ip, item);
  }
  if (item.count >= ROLE_MAX_ATTEMPTS) return true;
  item.count++;
  return false;
}

function checkRoleCode(requestId, code) {
  const cleanId = String(requestId || "").trim();
  const item = roleCodes.get(cleanId);
  if (!item) return false;
  if (Date.now() >= item.expiresAt) { roleCodes.delete(cleanId); return false; }
  const supplied = crypto.createHash("sha256").update(String(code || ""), "utf8").digest();
  const active = crypto.createHash("sha256").update(String(item.code || ""), "utf8").digest();
  return crypto.timingSafeEqual(supplied, active);
}

async function sendRoleCodeEmail(code) {
  const transporter = mailer();
  if (!transporter || !process.env.SMTP_USER || !process.env.SMTP_PASS) throw new Error("SMTP is not configured");
  await transporter.sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER,
    to: ROLE_CODE_RECIPIENTS.join(", "),
    subject: "NutriTrack — كود صلاحية جديد",
    text: `كود صلاحية إنشاء حساب المدرب هو: ${code}
الكود صالح لمدة 10 دقائق ويُستخدم مرة واحدة فقط.`,
    html: `<div dir="rtl" style="font-family:Arial,sans-serif;max-width:620px;margin:auto;padding:30px;color:#172033"><h2>Nutri<span style="color:#16a67a">Track</span></h2><p>تم طلب كود صلاحية جديد لإنشاء حساب المدرب:</p><div style="font-size:30px;font-weight:700;letter-spacing:5px;margin:24px 0">${code}</div><p style="color:#7d8799;font-size:13px">الكود صالح لمدة 10 دقائق ويعمل مرة واحدة فقط.</p></div>`
  });
}

async function createRoleCode() {
  const requestId = crypto.randomUUID();
  const code = generateRoleCode();
  const expiresAt = Date.now() + ROLE_CODE_TTL_MS;
  roleCodes.set(requestId, { code, expiresAt });
  setTimeout(() => {
    const item = roleCodes.get(requestId);
    if (item && Date.now() >= item.expiresAt) roleCodes.delete(requestId);
  }, ROLE_CODE_TTL_MS + 1000);
  try {
    await sendRoleCodeEmail(code);
    return { requestId, expiresAt };
  } catch (e) {
    roleCodes.delete(requestId);
    throw e;
  }
}

function mailer() {
  if (!process.env.SMTP_HOST) return null;
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE || "false").toLowerCase() === "true",
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}


// ============================================================
// Weekly trainee motivation emails
// ============================================================
async function sendWeeklyMotivationEmail(trainee) {
  const email = normalizeEmail(trainee?.accountEmail);
  if (!email || !validEmail(email)) return false;
  const coach = getCoachForKey(trainee.coachKey);
  const coachLabel = coach?.name || "مدربك";
  const transporter = mailer();
  if (!transporter || !process.env.SMTP_USER || !process.env.SMTP_PASS) return false;
  await transporter.sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER,
    to: email,
    subject: "NutriTrack — أسبوع جديد 💪",
    text:
      `أهلًا ${trainee.name || "بك"}!\n\n` +
      `أسبوع جديد = فرصة جديدة تقربك من هدفك. 💚\n` +
      `هدفك الحالي: ${trainee.goal || "هدفك الغذائي"}.\n` +
      `مدربك: ${coachLabel}.\n\n` +
      `كمّل التزامك، وحتى لوحصل يوم صعب، ارجع تاني وكمل. أنت تقدر. 🔥\n` +
      `NutriTrack`,
    html: `
      <div dir="rtl" style="font-family:Arial,sans-serif;max-width:620px;margin:auto;padding:30px;color:#172033">
        <h2>Nutri<span style="color:#16a67a">Track</span></h2>
        <p>أهلًا <b>${trainee.name || "بك"}</b> 👋</p>
        <p style="font-size:18px;line-height:1.9">أسبوع جديد = فرصة جديدة تقربك من هدفك. 💚</p>
        <p><b>هدفك:</b> ${trainee.goal || "هدفك الغذائي"}</p>
        <p><b>مدربك:</b> ${coachLabel}</p>
        <div style="margin:24px 0;padding:16px;background:#e9faf4;border:1px solid #c8efdf;border-radius:16px;color:#08765b;font-weight:700">كمّل التزامك، وحتى لوحصل يوم صعب، ارجع تاني وكمل. أنت تقدر. 🔥</div>
        <p style="color:#7d8799;font-size:13px">رسالة تشجيعية أسبوعية من NutriTrack.</p>
      </div>`
  });
  return true;
}

async function sendDueWeeklyMotivationEmails() {
  const now = Date.now();
  for (const trainee of appData.trainees) {
    if (!trainee || !trainee.accountEmail || !trainee.coachKey) continue;
    const last = trainee.lastWeeklyEmailAt ? new Date(trainee.lastWeeklyEmailAt).getTime() : 0;
    if (last && now - last < 7 * 24 * 60 * 60 * 1000) continue;
    try {
      const sent = await sendWeeklyMotivationEmail(trainee);
      if (sent) {
        trainee.lastWeeklyEmailAt = new Date(now).toISOString();
        saveData();
      }
    } catch (e) {
      console.error("WEEKLY MOTIVATION EMAIL ERROR:", trainee.accountEmail, e.message);
    }
  }
}

function initializeWeeklyEmailSchedule() {
  let changed = false;
  const now = new Date().toISOString();
  for (const trainee of appData.trainees) {
    if (trainee && !trainee.lastWeeklyEmailAt) {
      trainee.lastWeeklyEmailAt = now;
      changed = true;
    }
  }
  if (changed) saveData();
}

function scheduleWeeklyMotivationEmails() {
  initializeWeeklyEmailSchedule();
  setInterval(() => {
    sendDueWeeklyMotivationEmails();
  }, 60 * 60 * 1000);
}

async function sendCode(email, code) {
  const transporter = mailer();
  if (!transporter || !process.env.SMTP_USER || !process.env.SMTP_PASS) throw new Error("SMTP is not configured");
  await transporter.sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER,
    to: email,
    subject: "NutriTrack — كود تأكيد البريد الإلكتروني",
    text: `كود تأكيد بريدك الإلكتروني في NutriTrack هو: ${code}\nالكود صالح لمدة 10 دقائق.`,
    html: `<div dir="rtl" style="font-family:Arial,sans-serif"><h2>NutriTrack</h2><p>كود تأكيد بريدك الإلكتروني:</p><div style="font-size:30px;font-weight:700;letter-spacing:8px;margin:20px 0">${code}</div><p>الكود صالح لمدة 10 دقائق.</p></div>`
  });
}

async function sendResetLink(email, token) {
  const transporter = mailer();
  if (!transporter || !process.env.SMTP_USER || !process.env.SMTP_PASS) throw new Error("SMTP is not configured");
  const baseUrl = String(process.env.APP_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
  const resetUrl = `${baseUrl}/reset-password.html?token=${encodeURIComponent(token)}`;
  await transporter.sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER,
    to: email,
    subject: "NutriTrack — إعادة تعيين كلمة المرور",
    text: `مرحبًا،\n\nتم طلب إعادة تعيين كلمة المرور الخاصة بحسابك في NutriTrack.\n\n${resetUrl}\n\nالرابط صالح لمدة 10 دقائق فقط.`,
    html: `<div dir="rtl" style="font-family:Arial,sans-serif;max-width:600px;margin:auto;padding:30px;color:#172033"><h2>Nutri<span style="color:#16a67a">Track</span></h2><p>تم طلب إعادة تعيين كلمة المرور الخاصة بحسابك.</p><div style="margin:30px 0"><a href="${resetUrl}" style="display:inline-block;padding:14px 24px;background:#16a67a;color:#fff;text-decoration:none;border-radius:12px;font-weight:700">تعيين كلمة مرور جديدة</a></div><p style="color:#7d8799;font-size:13px">الرابط صالح لمدة 10 دقائق فقط.</p></div>`
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS"
    });
    return res.end();
  }

  if (req.url === "/api/send-verification" && req.method === "POST") {
    try {
      const { email } = await readBody(req);
      const n = normalizeEmail(email);
      if (!validEmail(n)) return json(res, 400, { message: "الإيميل غير صحيح." });
      const code = String(crypto.randomInt(100000, 1000000));
      codes.set(n, { code, expires: Date.now() + 10 * 60 * 1000 });
      await sendCode(n, code);
      return json(res, 200, { ok: true });
    } catch (e) {
      console.error(e);
      return json(res, 500, { message: "تعذر إرسال كود التأكيد. تأكد من إعدادات البريد." });
    }
  }

  if (req.url === "/api/verify-code" && req.method === "POST") {
    try {
      const { email, code } = await readBody(req);
      const item = codes.get(normalizeEmail(email));
      if (!item || Date.now() > item.expires || String(code) !== item.code)
        return json(res, 400, { message: "كود التأكيد غير صحيح أو منتهي." });
      codes.delete(normalizeEmail(email));
      return json(res, 200, { ok: true });
    } catch (e) {
      return json(res, 400, { message: "تعذر التحقق من الكود." });
    }
  }

  if (req.url === "/api/send-reset-link" && req.method === "POST") {
    try {
      const { email } = await readBody(req);
      const n = normalizeEmail(email);
      if (!validEmail(n)) return json(res, 400, { message: "الإيميل غير صحيح." });
      const token = crypto.randomBytes(32).toString("hex");
      resetTokens.set(token, { email: n, expires: Date.now() + RESET_TOKEN_MS });
      try { await sendResetLink(n, token); }
      catch (e) { resetTokens.delete(token); throw e; }
      return json(res, 200, { ok: true, message: "تم إرسال رابط إعادة تعيين كلمة المرور إلى بريدك الإلكتروني." });
    } catch (e) {
      console.error(e);
      return json(res, 500, { message: "تعذر إرسال رابط إعادة تعيين كلمة المرور. تأكد من إعدادات البريد." });
    }
  }

  if (req.url === "/api/reset-token" && req.method === "POST") {
    try {
      const { token } = await readBody(req);
      const item = resetTokens.get(String(token || "").trim());
      if (!item) return json(res, 400, { message: "رابط إعادة تعيين كلمة المرور غير صحيح أو منتهي." });
      if (Date.now() > item.expires) {
        resetTokens.delete(String(token || "").trim());
        return json(res, 400, { message: "رابط إعادة تعيين كلمة المرور منتهي." });
      }
      return json(res, 200, { ok: true, email: item.email });
    } catch (e) {
      return json(res, 400, { message: "تعذر التحقق من رابط إعادة تعيين كلمة المرور." });
    }
  }

  if (req.url === "/api/complete-reset" && req.method === "POST") {
    try {
      const { token, passwordHash } = await readBody(req);
      const cleanToken = String(token || "").trim();
      const item = resetTokens.get(cleanToken);
      if (!item) return json(res, 400, { message: "رابط إعادة تعيين كلمة المرور غير صحيح أو منتهي." });
      if (Date.now() > item.expires) {
        resetTokens.delete(cleanToken);
        return json(res, 400, { message: "رابط إعادة تعيين كلمة المرور منتهي." });
      }
      resetTokens.delete(cleanToken);
      return json(res, 200, { ok: true, email: item.email, passwordHash: String(passwordHash || "") });
    } catch (e) {
      console.error(e);
      return json(res, 400, { message: "تعذر إعادة تعيين كلمة المرور." });
    }
  }

  if (req.url === "/api/role-code/request" && req.method === "POST") {
    try {
      const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown").split(",")[0].trim();
      if (roleRateLimited(ip)) return json(res, 429, { message: "محاولات كثيرة. حاول بعد 10 دقائق." });
      const result = await createRoleCode();
      return json(res, 200, { ok: true, requestId: result.requestId, expiresAt: result.expiresAt });
    } catch (e) {
      console.error("ROLE CODE EMAIL ERROR:", e.message);
      return json(res, 500, { message: "تعذر إرسال كود الصلاحية. تأكد من إعدادات البريد." });
    }
  }

  if (req.url === "/api/role-code" && req.method === "POST") {
    try {
      const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown").split(",")[0].trim();
      if (roleRateLimited(ip)) return json(res, 429, { message: "محاولات كثيرة. حاول بعد 10 دقائق." });
      const { requestId, code } = await readBody(req);
      if (!String(requestId || "").trim()) return json(res, 400, { message: "طلب الكود غير صحيح." });
      if (!String(code || "").trim()) return json(res, 400, { message: "اكتب الكود السري أولاً." });
      if (!checkRoleCode(requestId, code)) return json(res, 403, { message: "الكود السري غير صحيح أو منتهي." });
      roleCodes.delete(String(requestId).trim());
      return json(res, 200, { ok: true });
    } catch (e) {
      console.error(e);
      return json(res, 400, { message: "تعذر التحقق من الكود." });
    }
  }

  if (req.url === "/api/app/bootstrap" && req.method === "GET") {
    const coaches = appData.users.filter(u => u.role === "coach").map(cleanUser);
    const claimedCoachKeys = new Set(coaches.map(c => c.coachKey).filter(Boolean));
    const availableCoachKeys = COACH_OPTIONS.filter(c => !claimedCoachKeys.has(c.key)).map(c => c.key);
    return json(res, 200, { ok: true, coaches, coachOptions: COACH_OPTIONS, availableCoachKeys });
  }

  if (req.url === "/api/users/profile" && req.method === "POST") {
    try {
      const payload = await readBody(req);
      const email = normalizeEmail(payload.email);
      const role = String(payload.role || "");
      const name = String(payload.name || "").trim();

      if (!validEmail(email) || !role || !validUserName(name))
        return json(res, 400, { message: "الاسم يجب أن يكون من 3 إلى 11 حرفًا." });

      if (!accountNameAvailable(name, email))
        return json(res, 409, { message: "الاسم ده مستخدم بالفعل، اختار اسم مختلف." });

      let user = appData.users.find(u => normalizeEmail(u.email) === email);

      if (role === "coach") {
        const coachKey = String(payload.coachKey || "");
        if (!COACH_KEYS.has(coachKey))
          return json(res, 400, { message: "اختيار المدرب غير صحيح." });
        if (!coachKeyAvailable(coachKey, email))
          return json(res, 409, { message: "اسم المدرب ده مستخدم بالفعل، اختار اسم مدرب آخر." });
      }

      if (user) Object.assign(user, payload, { email, role, name });
      else {
        user = { ...payload, email, role, name };
        appData.users.push(user);
      }

      saveData();
      return json(res, 200, { ok: true, user: cleanUser(user) });
    } catch (e) {
      console.error(e);
      return json(res, 400, { message: "تعذر حفظ بيانات الحساب." });
    }
  }

  if (req.url === "/api/trainees/submit" && req.method === "POST") {
    try {
      const payload = await readBody(req);
      const email = normalizeEmail(payload.accountEmail);
      if (!validEmail(email) || !payload.coachKey)
        return json(res, 400, { message: "بيانات المتدرب غير مكتملة." });

      const existing = findTraineeByEmail(email);
      const item = {
        id: existing?.id || Date.now(),
        accountEmail: email,
        name: String(payload.name || "").trim(),
        phone: String(payload.phone || "").trim(),
        age: Number(payload.age || 0),
        weight: Number(payload.weight || 0),
        startWeight: Number(payload.startWeight ?? payload.weight ?? 0),
        height: Number(payload.height || 0),
        goal: String(payload.goal || "متابعة غذائية"),
        healthNotes: String(payload.healthNotes || "لا يوجد"),
        medicalHistory: String(payload.medicalHistory || ""),
        bp: String(payload.bp || ""),
        hr: Number(payload.hr || 0),
        glucose: String(payload.glucose || ""),
        heartDisease: String(payload.heartDisease || ""),
        cholesterol: String(payload.cholesterol || ""),
        kidney: String(payload.kidney || ""),
        liver: String(payload.liver || ""),
        thyroid: String(payload.thyroid || ""),
        gastrointestinal: String(payload.gastrointestinal || ""),
        foodAllergy: String(payload.foodAllergy || ""),
        medications: String(payload.medications || ""),
        pastConditions: String(payload.pastConditions || ""),
        currentDiet: String(payload.currentDiet || ""),
        mealsPerDay: Number(payload.mealsPerDay || 0),
        forbiddenFoods: String(payload.forbiddenFoods || ""),
        foodPreferences: String(payload.foodPreferences || ""),
        fitnessLevel: String(payload.fitnessLevel || ""),
        fitnessNotes: String(payload.fitnessNotes || ""),
        coachKey: String(payload.coachKey),
        status: String(payload.status || "pending"),
        follow: String(payload.follow || "جديد"),
        online: payload.online !== false,
        lastSeenAt: String(payload.lastSeenAt || new Date().toISOString()),
        lastWeeklyEmailAt: String(existing?.lastWeeklyEmailAt || new Date().toISOString()),
        updatedAt: new Date().toISOString(),
        createdAt: existing?.createdAt || new Date().toISOString()
      };
      if (existing) Object.assign(existing, item); else appData.trainees.push(item);
      saveData();
      return json(res, 200, { ok: true, trainee: item });
    } catch (e) {
      console.error(e);
      return json(res, 400, { message: "تعذر إرسال بيانات المتدرب." });
    }
  }

  if (req.url.startsWith("/api/trainees/by-coach?coachKey=") && req.method === "GET") {
    const coachKey = decodeURIComponent(req.url.split("=")[1] || "");
    return json(res, 200, { ok: true, trainees: appData.trainees.filter(t => t.coachKey === coachKey) });
  }

  if (req.url.startsWith("/api/trainee/by-email?email=") && req.method === "GET") {
    const email = normalizeEmail(decodeURIComponent(req.url.split("=")[1] || ""));
    return json(res, 200, { ok: true, trainee: findTraineeByEmail(email) });
  }

  if (req.url === "/api/activity/ping" && req.method === "POST") {
    try {
      const { email } = await readBody(req);
      const trainee = findTraineeByEmail(email);
      if (!trainee) return json(res, 404, { message: "المتدرب غير موجود." });
      const now = new Date().toISOString();
      trainee.lastSeenAt = now;
      trainee.online = true;
      trainee.updatedAt = now;
      saveData();
      return json(res, 200, { ok: true, trainee });
    } catch (e) {
      console.error(e);
      return json(res, 400, { message: "تعذر تحديث حالة النشاط." });
    }
  }

  if (req.url === "/api/activity/logout" && req.method === "POST") {
    try {
      const { email } = await readBody(req);
      const trainee = findTraineeByEmail(email);
      if (trainee) {
        trainee.online = false;
        trainee.updatedAt = new Date().toISOString();
        saveData();
      }
      return json(res, 200, { ok: true });
    } catch (e) {
      return json(res, 400, { message: "تعذر تسجيل الخروج." });
    }
  }

  if (req.url === "/api/checkins/save" && req.method === "POST") {
    try {
      const payload = await readBody(req);
      appData.checkins.push({ ...payload, id: Date.now(), createdAt: new Date().toISOString() });
      const t = appData.trainees.find(x => Number(x.id) === Number(payload.trainee));
      if (t) {
        t.weight = Number(payload.weight || t.weight);
        t.week = Number(payload.week || t.week || 0);
        t.follow = "اليوم";
        if (payload.fitnessLevel) t.fitnessLevel = String(payload.fitnessLevel);
        if (payload.adherence !== undefined) t.lastAdherence = Number(payload.adherence || 0);
        t.status = "active";
        t.lastSeenAt = new Date().toISOString();
      }
      saveData();
      return json(res, 200, { ok: true });
    } catch (e) {
      return json(res, 400, { message: "تعذر حفظ المتابعة." });
    }
  }

  if (req.url === "/api/plans/save" && req.method === "POST") {
    try {
      const payload = await readBody(req);
      const plan = { ...payload, id: Date.now(), createdAt: new Date().toISOString() };
      appData.coachPlans.push(plan);
      saveData();
      return json(res, 200, { ok: true, plan });
    } catch (e) {
      return json(res, 400, { message: "تعذر إرسال المتابعة للمتدرب." });
    }
  }

  if (req.url.startsWith("/api/plans/by-trainee?email=") && req.method === "GET") {
    const email = normalizeEmail(decodeURIComponent(req.url.split("=")[1] || ""));
    const trainee = findTraineeByEmail(email);
    const plans = trainee ? appData.coachPlans.filter(p => Number(p.traineeId) === Number(trainee.id)) : [];
    return json(res, 200, { ok: true, plans: plans.slice().reverse() });
  }

  if (req.url === "/api/messages/save" && req.method === "POST") {
    try {
      const payload = await readBody(req);
      const item = { ...payload, id: Date.now(), createdAt: new Date().toISOString(), read: false };
      appData.coachMessages.push(item);
      saveData();
      return json(res, 200, { ok: true, message: item });
    } catch (e) {
      return json(res, 400, { message: "تعذر إرسال الرسالة." });
    }
  }

  if (req.url.startsWith("/api/messages/by-coach?coachKey=") && req.method === "GET") {
    const coachKey = decodeURIComponent(req.url.split("=")[1] || "");
    return json(res, 200, { ok: true, messages: appData.coachMessages.filter(m => m.coachKey === coachKey).slice().reverse() });
  }

  if (req.url.startsWith("/reset-password.html") && req.method === "GET") {
    const resetPage = path.join(ROOT, "reset-password.html");
    fs.readFile(resetPage, (err, data) => {
      if (err) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end("Reset password page not found");
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(data);
    });
    return;
  }

  let urlPath;
  try { urlPath = decodeURIComponent(req.url.split("?")[0]); }
  catch { return json(res, 400, { message: "Bad request" }); }

  if (urlPath === "/") urlPath = "/index.html";

  const file = path.normalize(path.join(ROOT, urlPath));
  if (file !== ROOT && !file.startsWith(ROOT + path.sep)) return json(res, 403, { message: "Forbidden" });

  const blocked = new Set(["server.js","package.json","package-lock.json",".env","nutritrack-data.json"]);
  if (blocked.has(path.basename(file))) return json(res, 403, { message: "Forbidden" });

  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Not found");
    }
    const ext = path.extname(file).toLowerCase();
    const types = {
      ".html":"text/html; charset=utf-8",
      ".js":"text/javascript; charset=utf-8",
      ".css":"text/css; charset=utf-8",
      ".json":"application/json; charset=utf-8",
      ".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".webp":"image/webp",".svg":"image/svg+xml",".txt":"text/plain; charset=utf-8"
    };
    res.writeHead(200, {"Content-Type":types[ext]||"application/octet-stream"});
    res.end(data);
  });
});

server.on("error", err => {
  if (err.code === "EADDRINUSE") {
    console.error(`Port ${PORT} is already in use. Close the existing NutriTrack process or change PORT in .env.`);
    process.exit(1);
  }
  console.error("SERVER ERROR:", err);
  process.exit(1);
});

(async () => {
  scheduleWeeklyMotivationEmails();

  server.listen(PORT, () => {
    console.log(`NutriTrack running on http://localhost:${PORT}`);
  });
})();