require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const XLSX = require("xlsx");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");
const path = require("path");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false } : false
});
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8 * 1024 * 1024 } });

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 1000 * 60 * 60 * 12 }
}));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/auth/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false }));

const norm = v => String(v ?? "").replace(/[۰-۹]/g, d => "۰۱۲۳۴۵۶۷۸۹".indexOf(d)).replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d)).trim();
const digits = v => norm(v).replace(/\D/g, "");
const phoneNorm = v => digits(v);
const nationalNorm = v => digits(v).replace(/^0+/, "");
const money = v => Math.max(0, Math.round(Number(v) || 0));

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS people (
      id BIGSERIAL PRIMARY KEY, full_name TEXT NOT NULL, phone TEXT UNIQUE NOT NULL,
      national_id_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
      is_admin BOOLEAN NOT NULL DEFAULT FALSE,
      must_change_password BOOLEAN NOT NULL DEFAULT TRUE, active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS events (
      id BIGSERIAL PRIMARY KEY, title TEXT NOT NULL, event_date DATE NOT NULL,
      default_amount BIGINT NOT NULL DEFAULT 0, description TEXT DEFAULT '',
      is_legacy BOOLEAN NOT NULL DEFAULT FALSE,
      active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS debts (
      id BIGSERIAL PRIMARY KEY, person_id BIGINT NOT NULL REFERENCES people(id),
      event_id BIGINT NOT NULL REFERENCES events(id), amount BIGINT NOT NULL CHECK(amount >= 0),
      paid_amount BIGINT NOT NULL DEFAULT 0 CHECK(paid_amount >= 0),
      note TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(person_id, event_id), CHECK(paid_amount <= amount)
    );
    CREATE INDEX IF NOT EXISTS debts_person_idx ON debts(person_id);
    CREATE INDEX IF NOT EXISTS debts_event_idx ON debts(event_id);
  `);
  // Migrations for databases created by earlier versions.
  await pool.query(`ALTER TABLE people ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE`);
  await pool.query(`UPDATE people SET is_admin=(role='admin') WHERE is_admin=FALSE AND role='admin'`);

  // Canonicalize phone numbers already stored by older versions. Persian and
  // Arabic-Indic digits become English digits, and separators are removed.
  // This makes old records match new entries regardless of the keyboard used.
  const existingPhones = await pool.query(`SELECT id, phone FROM people`);
  for (const person of existingPhones.rows) {
    const canonicalPhone = phoneNorm(person.phone);
    if (!canonicalPhone || canonicalPhone === person.phone) continue;
    const conflict = await pool.query(
      `SELECT id FROM people WHERE phone=$1 AND id<>$2 LIMIT 1`,
      [canonicalPhone, person.id]
    );
    if (conflict.rowCount) {
      console.warn(`Phone normalization skipped for person ${person.id}: canonical number already belongs to person ${conflict.rows[0].id}`);
      continue;
    }
    await pool.query(`UPDATE people SET phone=$1 WHERE id=$2`, [canonicalPhone, person.id]);
  }

  await pool.query(`ALTER TABLE events ADD COLUMN IF NOT EXISTS is_legacy BOOLEAN NOT NULL DEFAULT FALSE`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS events_single_legacy_idx ON events(is_legacy) WHERE is_legacy=TRUE`);
  await pool.query(`INSERT INTO events(title,event_date,default_amount,description,is_legacy,active)
    SELECT 'بدهی گذشته', DATE '1900-01-01', 0, 'بدهی مربوط به سال‌های گذشته', TRUE, TRUE
    WHERE NOT EXISTS (SELECT 1 FROM events WHERE is_legacy=TRUE)`);
  // Fully settled debts are not active debts and should not appear in debtor lists.
  await pool.query(`DELETE FROM debts WHERE amount > 0 AND paid_amount >= amount`);
}

async function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "ابتدا وارد سامانه شوید." });
  try {
    const q = await pool.query("SELECT active FROM people WHERE id=$1", [req.session.user.id]);
    if (!q.rowCount || !q.rows[0].active) {
      return req.session.destroy(() => res.status(401).json({ error: "این حساب غیرفعال شده است. برای ادامه با مدیر سامانه تماس بگیرید." }));
    }
    next();
  } catch (e) { next(e); }
}
async function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== "admin")
    return res.status(403).json({ error: "دسترسی مدیر لازم است." });
  try {
    const q = await pool.query("SELECT active,is_admin FROM people WHERE id=$1", [req.session.user.id]);
    if (!q.rowCount || !q.rows[0].active || !q.rows[0].is_admin) return res.status(403).json({ error: "دسترسی مدیریتی این حساب غیرفعال شده است." });
    next();
  } catch (e) { next(e); }
}
const publicUser = u => ({ id: u.id, name: u.full_name, phone: u.phone, role: (u.is_admin || u.role === 'admin') ? 'admin' : 'user', mustChangePassword: u.must_change_password });

app.post("/api/auth/login", async (req, res) => {
  try {
    const phone = phoneNorm(req.body.phone);
    const password = String(req.body.password || "");
    if (!phone || !password) return res.status(400).json({ error: "شماره موبایل و رمز عبور را وارد کنید." });
    const q = await pool.query("SELECT * FROM people WHERE phone=$1 AND active=TRUE", [phone]);
    const user = q.rows[0];
    if (!user || !(await bcrypt.compare(password, user.national_id_hash)))
      return res.status(401).json({ error: "شماره موبایل یا رمز عبور اشتباه است." });
    req.session.user = publicUser(user);
    res.json({ user: req.session.user });
  } catch (e) { console.error(e); res.status(500).json({ error: "خطا در ورود." }); }
});
app.post("/api/auth/logout", (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/auth/me", (req, res) => res.json({ user: req.session.user || null }));

app.post("/api/auth/change-password", requireAuth, async (req, res) => {
  const password = String(req.body.password || "");
  if (password.length < 10) return res.status(400).json({ error: "رمز جدید باید حداقل ۱۰ کاراکتر باشد." });
  const hash = await bcrypt.hash(password, 12);
  await pool.query("UPDATE people SET national_id_hash=$1, must_change_password=FALSE WHERE id=$2", [hash, req.session.user.id]);
  req.session.user.mustChangePassword = false;
  res.json({ ok: true });
});

app.get("/api/dashboard", requireAuth, async (req, res) => {
  const uid = req.session.user.id;
  const isAdmin = req.session.user.role === "admin";
  if (isAdmin) {
    const activeAdmin = await pool.query("SELECT active,is_admin FROM people WHERE id=$1", [uid]);
    if (!activeAdmin.rowCount || !activeAdmin.rows[0].active || !activeAdmin.rows[0].is_admin)
      return res.status(403).json({ error: "دسترسی مدیریتی این حساب غیرفعال شده است." });
  }
  if (!isAdmin) {
    const q = await pool.query(`
      SELECT d.id, e.title,
      CASE WHEN e.is_legacy THEN NULL ELSE e.event_date END AS event_date,
      d.amount, d.paid_amount, (d.amount-d.paid_amount) AS remaining, d.note
      FROM debts d JOIN events e ON e.id=d.event_id
      WHERE d.person_id=$1 ORDER BY e.event_date DESC, d.id DESC`, [uid]);
    const total = q.rows.reduce((s, x) => s + Number(x.remaining), 0);
    return res.json({ debts: q.rows, total, count: q.rows.length });
  }
  const [sum, people, events, top] = await Promise.all([
    pool.query("SELECT COALESCE(SUM(amount-paid_amount),0) AS total, COUNT(*) AS debt_count FROM debts WHERE amount>paid_amount"),
    pool.query("SELECT COUNT(*) AS count FROM people WHERE active=TRUE"),
    pool.query("SELECT COUNT(*) AS count FROM events WHERE active=TRUE AND is_legacy=FALSE"),
    pool.query(`SELECT p.id,p.full_name,p.phone,COALESCE(SUM(d.amount-d.paid_amount),0) AS total
      FROM people p JOIN debts d ON d.person_id=p.id WHERE d.amount>d.paid_amount
      GROUP BY p.id HAVING SUM(d.amount-d.paid_amount)>0 ORDER BY total DESC LIMIT 10`)
  ]);
  const mine = await pool.query(`SELECT d.id,e.title,CASE WHEN e.is_legacy THEN NULL ELSE e.event_date END AS event_date,
    d.amount,d.paid_amount,(d.amount-d.paid_amount) AS remaining,d.note
    FROM debts d JOIN events e ON e.id=d.event_id WHERE d.person_id=$1 ORDER BY e.event_date DESC,d.id DESC`, [uid]);
  res.json({ total: Number(sum.rows[0].total), debtCount: Number(sum.rows[0].debt_count),
    peopleCount: Number(people.rows[0].count), eventCount: Number(events.rows[0].count), topDebtors: top.rows,
    myDebts: mine.rows, myTotal: mine.rows.reduce((a,x)=>a+Number(x.remaining),0) });
});

app.get("/api/people/search", requireAdmin, async (req, res) => {
  const term = String(req.query.q || "").trim();
  if (term.length < 1) return res.json([]);
  const q = await pool.query(`SELECT id,full_name,phone FROM people
    WHERE active=TRUE AND (full_name ILIKE $1 OR ($2 <> '' AND phone LIKE $2))
    ORDER BY full_name LIMIT 12`, [`%${term}%`, digits(term) ? `%${digits(term)}%` : '']);
  res.json(q.rows);
});

app.get("/api/events", requireAuth, async (req, res) => {
  const q = await pool.query("SELECT id,title,event_date,default_amount,description FROM events WHERE active=TRUE AND is_legacy=FALSE ORDER BY event_date DESC");
  res.json(q.rows);
});
app.get("/api/admin/events/:id/debtors", requireAdmin, async (req, res) => {
  const eventId = Number(req.params.id);
  if (!Number.isInteger(eventId) || eventId <= 0) return res.status(400).json({ error: "شناسه برنامه نامعتبر است." });
  const q = await pool.query(`SELECT p.id,p.full_name,p.phone,d.amount,d.paid_amount,
      (d.amount-d.paid_amount) AS remaining,d.note
    FROM debts d JOIN people p ON p.id=d.person_id
    JOIN events e ON e.id=d.event_id
    WHERE d.event_id=$1 AND e.is_legacy=FALSE AND d.amount>d.paid_amount
    ORDER BY remaining DESC,p.full_name`, [eventId]);
  res.json(q.rows);
});

app.post("/api/events", requireAdmin, async (req, res) => {
  const { title, date, amount, description } = req.body;
  if (!title || !date) return res.status(400).json({ error: "عنوان و تاریخ الزامی است." });
  const q = await pool.query("INSERT INTO events(title,event_date,default_amount,description) VALUES($1,$2,$3,$4) RETURNING *",
    [String(title).trim(), date, money(amount), String(description || "")]);
  res.json(q.rows[0]);
});
app.put("/api/events/:id", requireAdmin, async (req, res) => {
  const { title, date, amount, description } = req.body;
  const q = await pool.query(`UPDATE events SET title=$1,event_date=$2,default_amount=$3,description=$4
    WHERE id=$5 AND is_legacy=FALSE RETURNING *`, [String(title).trim(), date, money(amount), String(description || ""), req.params.id]);
  if (!q.rowCount) return res.status(404).json({ error: "برنامه پیدا نشد." });
  res.json(q.rows[0]);
});
app.delete("/api/events/:id", requireAdmin, async (req, res) => {
  const q = await pool.query("UPDATE events SET active=FALSE WHERE id=$1 AND is_legacy=FALSE RETURNING id", [req.params.id]);
  if (!q.rowCount) return res.status(404).json({ error: "برنامه پیدا نشد." });
  res.json({ ok: true });
});

app.post("/api/debts", requireAdmin, async (req, res) => {
  const personId = Number(req.body.personId);
  const requestedEvent = String(req.body.eventId || "");
  if (!Number.isInteger(personId) || personId <= 0 || !requestedEvent)
    return res.status(400).json({ error: "فرد و برنامه را انتخاب کنید." });
  try {
    const person = await pool.query("SELECT id FROM people WHERE id=$1 AND active=TRUE", [personId]);
    if (!person.rowCount) return res.status(400).json({ error: "فرد انتخاب‌شده معتبر نیست." });
    let eventId, amount;
    if (requestedEvent === "legacy") {
      amount = money(req.body.amount);
      if (amount <= 0) return res.status(400).json({ error: "برای بدهی گذشته، مبلغی بیشتر از صفر وارد کنید." });
      const legacy = await pool.query("SELECT id FROM events WHERE is_legacy=TRUE AND active=TRUE LIMIT 1");
      if (!legacy.rowCount) return res.status(500).json({ error: "گزینه بدهی گذشته در سامانه پیدا نشد." });
      eventId = legacy.rows[0].id;
    } else {
      eventId = Number(requestedEvent);
      if (!Number.isInteger(eventId) || eventId <= 0) return res.status(400).json({ error: "برنامه انتخاب‌شده معتبر نیست." });
      const event = await pool.query("SELECT id,default_amount FROM events WHERE id=$1 AND active=TRUE AND is_legacy=FALSE", [eventId]);
      if (!event.rowCount) return res.status(400).json({ error: "برنامه انتخاب‌شده معتبر نیست." });
      // For regular events, the amount is always taken from the event definition.
      amount = Number(event.rows[0].default_amount);
      if (amount <= 0) return res.status(400).json({ error: "مبلغ پیش‌فرض این برنامه صفر است؛ ابتدا مبلغ برنامه را اصلاح کنید." });
    }
    const q = await pool.query(`INSERT INTO debts(person_id,event_id,amount,note) VALUES($1,$2,$3,$4)
      ON CONFLICT(person_id,event_id) DO UPDATE SET amount=EXCLUDED.amount,note=EXCLUDED.note
      RETURNING *`, [personId,eventId,amount,String(req.body.note || "")]);
    res.json(q.rows[0]);
  } catch (e) { console.error(e); res.status(400).json({ error: "ثبت بدهی انجام نشد." }); }
});
app.get("/api/admin/debts", requireAdmin, async (req, res) => {
  const q = await pool.query(`SELECT d.id,p.full_name,p.phone,e.title,
    CASE WHEN e.is_legacy THEN NULL ELSE e.event_date END AS event_date,
    d.amount,d.paid_amount,d.amount-d.paid_amount AS remaining,d.note
    FROM debts d JOIN people p ON p.id=d.person_id
    JOIN events e ON e.id=d.event_id WHERE d.amount>d.paid_amount ORDER BY remaining DESC,p.full_name`);
  res.json(q.rows);
});
app.patch("/api/admin/debts/:id/payment", requireAdmin, async (req, res) => {
  const paid = money(req.body.paidAmount);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const current = await client.query("SELECT id,amount,paid_amount FROM debts WHERE id=$1 FOR UPDATE", [req.params.id]);
    if (!current.rowCount || paid > Number(current.rows[0].amount)) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "مبلغ پرداختی نامعتبر است." });
    }
    const debt = current.rows[0];
    if (paid === Number(debt.amount)) {
      await client.query("DELETE FROM debts WHERE id=$1", [req.params.id]);
      await client.query("COMMIT");
      return res.json({ ok: true, deleted: true, message: "بدهی تسویه و از فهرست بدهکاران حذف شد." });
    }
    const updated = await client.query("UPDATE debts SET paid_amount=$1 WHERE id=$2 RETURNING *", [paid,req.params.id]);
    await client.query("COMMIT");
    res.json({ ...updated.rows[0], deleted: false });
  } catch (e) {
    await client.query("ROLLBACK"); console.error(e);
    res.status(500).json({ error: "ثبت پرداخت انجام نشد." });
  } finally { client.release(); }
});
app.delete("/api/admin/debts/:id", requireAdmin, async (req, res) => {
  await pool.query("DELETE FROM debts WHERE id=$1", [req.params.id]);
  res.json({ ok: true });
});

app.get("/api/admin/managers", requireAdmin, async (req, res) => {
  const q = await pool.query(`SELECT id,full_name,phone,active,created_at
    FROM people WHERE is_admin=TRUE ORDER BY active DESC,full_name`);
  res.json(q.rows);
});
app.post("/api/admin/managers", requireAdmin, async (req, res) => {
  const personId = Number(req.body.personId);
  if (!Number.isInteger(personId) || personId <= 0) return res.status(400).json({ error: "ابتدا یک فرد را انتخاب کنید." });
  const q = await pool.query(`UPDATE people SET is_admin=TRUE,role='admin'
    WHERE id=$1 AND active=TRUE AND is_admin=FALSE RETURNING id,full_name,phone,active,created_at`, [personId]);
  if (!q.rowCount) return res.status(400).json({ error: "این فرد پیدا نشد، غیرفعال است یا از قبل مدیر است." });
  res.json(q.rows[0]);
});
app.delete("/api/admin/managers/:id", requireAdmin, async (req, res) => {
  const managerId = Number(req.params.id);
  if (!Number.isInteger(managerId) || managerId <= 0) return res.status(400).json({ error: "شناسه مدیر نامعتبر است." });
  if (managerId === Number(req.session.user.id)) return res.status(400).json({ error: "برای حذف دسترسی خودتان، ابتدا با حساب مدیر دیگری وارد شوید." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT id FROM people WHERE is_admin=TRUE AND active=TRUE ORDER BY id FOR UPDATE");
    const target = await client.query("SELECT id FROM people WHERE id=$1 AND is_admin=TRUE AND active=TRUE", [managerId]);
    if (!target.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({ error: "مدیر فعال پیدا نشد." }); }
    const count = await client.query("SELECT COUNT(*)::int AS count FROM people WHERE is_admin=TRUE AND active=TRUE");
    if (Number(count.rows[0].count) <= 1) { await client.query("ROLLBACK"); return res.status(400).json({ error: "حداقل یک مدیر فعال باید در سامانه باقی بماند." }); }
    // Revoke only management privileges; keep the account active and all debts intact.
    await client.query("UPDATE people SET is_admin=FALSE,role='user' WHERE id=$1", [managerId]);
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (e) { await client.query("ROLLBACK"); console.error(e); res.status(500).json({ error: "حذف دسترسی مدیر انجام نشد." }); }
  finally { client.release(); }
});

app.post("/api/admin/people", requireAdmin, async (req, res) => {
  const name = String(req.body.fullName || "").trim();
  const phone = phoneNorm(req.body.phone);
  const nationalId = nationalNorm(req.body.nationalId);
  if (!name || phone.length < 10 || !nationalId) return res.status(400).json({ error: "نام، شماره موبایل معتبر و کد ملی الزامی است." });
  try {
    const hash = await bcrypt.hash(nationalId, 12);
    const q = await pool.query(`INSERT INTO people(full_name,phone,national_id_hash,role,is_admin,active)
      VALUES($1,$2,$3,'user',FALSE,TRUE) RETURNING id,full_name,phone`, [name,phone,hash]);
    res.json({ person: q.rows[0], message: "بدهکار با موفقیت اضافه شد. رمز اولیه ورود، کد ملی است." });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "این شماره موبایل قبلاً در سامانه ثبت شده است." });
    console.error(e); res.status(500).json({ error: "افزودن بدهکار انجام نشد." });
  }
});
app.get("/api/admin/people", requireAdmin, async (req, res) => {
  const q = await pool.query(`SELECT p.id,p.full_name,p.phone,p.active,p.is_admin,p.created_at,
      COALESCE(SUM(CASE WHEN d.amount>d.paid_amount THEN d.amount-d.paid_amount ELSE 0 END),0) AS remaining_total,
      COUNT(d.id) FILTER (WHERE d.amount>d.paid_amount) AS active_debt_count
    FROM people p LEFT JOIN debts d ON d.person_id=p.id
    GROUP BY p.id ORDER BY p.active DESC,p.full_name`);
  res.json(q.rows);
});
app.put("/api/admin/people/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const fullName = String(req.body.fullName || "").trim();
  const phone = phoneNorm(req.body.phone);
  const newPassword = String(req.body.newPassword || "");
  if (!Number.isInteger(id) || id <= 0 || !fullName || phone.length < 10)
    return res.status(400).json({ error: "نام و شماره موبایل معتبر الزامی است." });
  if (newPassword && newPassword.length < 10)
    return res.status(400).json({ error: "رمز جدید باید حداقل ۱۰ کاراکتر باشد." });
  try {
    const duplicate = await pool.query("SELECT id FROM people WHERE phone=$1 AND id<>$2", [phone,id]);
    if (duplicate.rowCount) return res.status(409).json({ error: "این شماره موبایل برای فرد دیگری ثبت شده است." });
    let q;
    if (newPassword) {
      const hash = await bcrypt.hash(newPassword,12);
      q = await pool.query(`UPDATE people SET full_name=$1,phone=$2,national_id_hash=$3,must_change_password=TRUE
        WHERE id=$4 RETURNING id,full_name,phone,active,is_admin`, [fullName,phone,hash,id]);
    } else {
      q = await pool.query(`UPDATE people SET full_name=$1,phone=$2
        WHERE id=$3 RETURNING id,full_name,phone,active,is_admin`, [fullName,phone,id]);
    }
    if (!q.rowCount) return res.status(404).json({ error: "فرد پیدا نشد." });
    res.json({ person:q.rows[0], passwordReset:!!newPassword });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "این شماره موبایل قبلاً ثبت شده است." });
    console.error(e); res.status(500).json({ error: "ویرایش اطلاعات فرد انجام نشد." });
  }
});
app.delete("/api/admin/people/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: "شناسه فرد نامعتبر است." });
  if (id === Number(req.session.user.id)) return res.status(400).json({ error: "امکان حذف حساب مدیر واردشده وجود ندارد." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const target = await client.query("SELECT id,is_admin,active FROM people WHERE id=$1 FOR UPDATE",[id]);
    if (!target.rowCount || !target.rows[0].active) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "حساب فعال پیدا نشد." });
    }
    if (target.rows[0].is_admin) {
      const admins = await client.query("SELECT COUNT(*)::int AS count FROM people WHERE is_admin=TRUE AND active=TRUE");
      if (Number(admins.rows[0].count)<=1) {
        await client.query("ROLLBACK");
        return res.status(400).json({ error: "حداقل یک مدیر فعال باید در سامانه باقی بماند." });
      }
    }
    // Soft-delete preserves debt history and foreign-key references.
    await client.query("UPDATE people SET active=FALSE,is_admin=FALSE,role='user' WHERE id=$1",[id]);
    await client.query("COMMIT");
    res.json({ ok:true, deactivated:true, message:"حساب غیرفعال شد؛ سوابق مالی برای گزارش‌ها محفوظ ماند." });
  } catch (e) {
    await client.query("ROLLBACK"); console.error(e);
    res.status(500).json({ error: "حذف حساب انجام نشد." });
  } finally { client.release(); }
});

app.post("/api/admin/import-people", requireAdmin, upload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "فایل اکسل انتخاب نشده است." });
  try {
    const wb = XLSX.read(req.file.buffer, { type: "buffer" });
    const rows = XLSX.utils.sheet_to_json(wb.Sheets[wb.SheetNames[0]], { defval: "" });
    let inserted = 0, updated = 0, skipped = 0;
    for (const row of rows) {
      const vals = Object.entries(row).reduce((a,[k,v]) => (a[String(k).trim().toLowerCase()] = v, a), {});
      const name = String(vals.name || vals.full_name || vals["نام و نام خانوادگی"] || vals["نام"] || "").trim();
      const phone = phoneNorm(vals.phone || vals.mobile || vals["شماره موبایل"] || vals["تلفن"] || "");
      const nid = nationalNorm(vals.national_id || vals.nationalcode || vals["کد ملی"] || vals["کدملی"] || "");
      if (!name || phone.length < 10 || !nid) { skipped++; continue; }
      const hash = await bcrypt.hash(nid, 12);
      const exists = await pool.query("SELECT id FROM people WHERE phone=$1", [phone]);
      if (exists.rowCount) {
        await pool.query("UPDATE people SET full_name=$1,national_id_hash=$2,active=TRUE WHERE phone=$3", [name,hash,phone]);
        updated++;
      } else {
        await pool.query("INSERT INTO people(full_name,phone,national_id_hash) VALUES($1,$2,$3)", [name,phone,hash]);
        inserted++;
      }
    }
    res.json({ inserted, updated, skipped, total: rows.length });
  } catch (e) { console.error(e); res.status(400).json({ error: "خواندن فایل اکسل ناموفق بود. ستون‌های فایل را بررسی کنید." }); }
});

app.get("/api/admin/export-debts", requireAdmin, async (req, res) => {
  const q = await pool.query(`SELECT p.full_name AS "نام",p.phone AS "شماره موبایل",e.title AS "برنامه",
    CASE WHEN e.is_legacy THEN NULL ELSE e.event_date END AS "تاریخ",d.amount AS "مبلغ بدهی",d.paid_amount AS "پرداخت شده",
    d.amount-d.paid_amount AS "مانده",d.note AS "توضیحات"
    FROM debts d JOIN people p ON p.id=d.person_id JOIN events e ON e.id=d.event_id ORDER BY p.full_name`);
  const ws = XLSX.utils.json_to_sheet(q.rows);
  const wb = XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb, ws, "گزارش بدهی‌ها");
  const buffer = XLSX.write(wb, { type: "buffer", bookType: "xlsx" });
  res.setHeader("Content-Disposition", "attachment; filename=debts-report.xlsx");
  res.type("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet").send(buffer);
});

app.get("/api/admin/template", requireAdmin, (req,res) => {
  const wb = XLSX.utils.book_new();
  const ws = XLSX.utils.aoa_to_sheet([["نام و نام خانوادگی","شماره موبایل","کد ملی"],["علی رضایی","09120000000","0012345678"]]);
  XLSX.utils.book_append_sheet(wb,ws,"افراد");
  const buffer = XLSX.write(wb,{type:"buffer",bookType:"xlsx"});
  res.setHeader("Content-Disposition","attachment; filename=people-template.xlsx");
  res.type("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet").send(buffer);
});


// ---------------- Soroush Plus bot (official Bot API + webhook) ----------------
const crypto = require("crypto");
const SOROUSH_TOKEN = String(process.env.SOROUSH_BOT_TOKEN || "").trim();
const SOROUSH_API_BASE = String(process.env.SOROUSH_API_BASE || "https://api.splus.ir/bot").replace(/\/+$/, "");
const SITE_PUBLIC_URL = String(process.env.SITE_URL || "https://mali-me0f.onrender.com").replace(/\/$/, "");
const SOROUSH_WEBHOOK_SECRET = String(process.env.SOROUSH_WEBHOOK_SECRET || (
  SOROUSH_TOKEN ? crypto.createHash("sha256").update("paygah-soroush-webhook:" + SOROUSH_TOKEN).digest("hex") : ""
)).trim();
const SOROUSH_WEBHOOK_PATH = SOROUSH_WEBHOOK_SECRET
  ? `/api/soroush/webhook/${SOROUSH_WEBHOOK_SECRET}` : "";

const spDigits = value => String(value ?? "")
  .replace(/[۰-۹]/g, d => "۰۱۲۳۴۵۶۷۸۹".indexOf(d))
  .replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d));
const spFa = value => spDigits(value).replace(/[0-9]/g, d => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]);
const spMoney = value => spFa(Math.round(Number(value) || 0).toLocaleString("en-US")) + " تومان";
function spJalali(value) {
  if (!value) return "ثبت نشده";
  try {
    const [gy, gm, gd] = String(value).slice(0, 10).split("-").map(Number);
    const gdm = [0,31,59,90,120,151,181,212,243,273,304,334];
    const gy2 = gm > 2 ? gy + 1 : gy;
    let days = 355666 + 365*gy + Math.floor((gy2+3)/4) - Math.floor((gy2+99)/100) + Math.floor((gy2+399)/400) + gd + gdm[gm-1];
    let jy = -1595 + 33*Math.floor(days/12053); days %= 12053;
    jy += 4*Math.floor(days/1461); days %= 1461;
    if (days > 365) { jy += Math.floor((days-1)/365); days = (days-1)%365; }
    let jm, jd;
    if (days < 186) { jm = 1 + Math.floor(days/31); jd = 1 + days%31; }
    else { jm = 7 + Math.floor((days-186)/30); jd = 1 + (days-186)%30; }
    return spFa(`${String(jy).padStart(4,"0")}/${String(jm).padStart(2,"0")}/${String(jd).padStart(2,"0")}`);
  } catch { return String(value); }
}
function spKeyboard(rows) {
  return { inline_keyboard: rows.map(row => row.map(([text, data, url]) =>
    url ? ({ text, url }) : ({ text, callback_data: data })
  )) };
}
function spMenu(isAdmin=false) {
  const rows = [
    [["💳 مشاهده بدهی من", "my_debts"], ["🔄 بروزرسانی", "refresh"]],
  ];
  if (isAdmin) rows.push([["📊 مجموع بدهی کل", "admin_total"]]);
  rows.push([["🌐 ورود به سایت", null, SITE_PUBLIC_URL], ["🚪 خروج", "logout"]]);
  return spKeyboard(rows);
}
async function spApi(method, payload={}) {
  if (!SOROUSH_TOKEN) throw new Error("SOROUSH_BOT_TOKEN تنظیم نشده است.");
  const url = `${SOROUSH_API_BASE}${SOROUSH_TOKEN}/${method}`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "PaygahMaliSoroushBot/1.0" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(20000)
  });
  const raw = await response.text();
  let body;
  try { body = JSON.parse(raw); }
  catch { throw new Error(`Soroush ${method}: پاسخ JSON معتبر نیست (HTTP ${response.status}).`); }
  const ok = body.ok ?? body.OK;
  if (!response.ok || ok !== true) {
    throw new Error(`Soroush ${method}: ${body.description || body.message || "درخواست ناموفق بود."} (HTTP ${response.status})`);
  }
  return body.result ?? body.data ?? {};
}
async function spSend(chatId, text, replyMarkup) {
  const payload = { chat_id: String(chatId), text: String(text) };
  if (replyMarkup) payload.reply_markup = replyMarkup;
  return spApi("sendMessage", payload);
}
async function spDeleteIncoming(chatId, messageId) {
  if (!messageId) return;
  try { await spApi("deleteMessage", { chat_id: String(chatId), message_id: Number(messageId) }); }
  catch (e) { console.warn("Soroush could not delete a sensitive incoming message:", e.message); }
}
async function spEnsureTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS soroush_bot_links (
      chat_id TEXT PRIMARY KEY,
      person_id BIGINT REFERENCES people(id) ON DELETE CASCADE,
      pending_phone TEXT,
      flow_step TEXT,
      flow_expires_at TIMESTAMPTZ,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS soroush_bot_updates (
      update_id BIGINT PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS soroush_bot_links_person_idx ON soroush_bot_links(person_id);
  `);
  await pool.query(`DELETE FROM soroush_bot_updates WHERE created_at < NOW() - INTERVAL '8 days'`);
}
async function spSetFlow(chatId, step, phone=null) {
  await pool.query(`
    INSERT INTO soroush_bot_links(chat_id,flow_step,pending_phone,flow_expires_at)
    VALUES($1,$2,$3,NOW()+INTERVAL '10 minutes')
    ON CONFLICT(chat_id) DO UPDATE SET person_id=NULL,flow_step=EXCLUDED.flow_step,
      pending_phone=EXCLUDED.pending_phone,flow_expires_at=EXCLUDED.flow_expires_at,updated_at=NOW()
  `, [String(chatId), step, phone]);
}
async function spClearFlow(chatId) {
  await pool.query(`UPDATE soroush_bot_links SET flow_step=NULL,pending_phone=NULL,flow_expires_at=NULL,updated_at=NOW() WHERE chat_id=$1`, [String(chatId)]);
}
async function spGetLink(chatId) {
  const q = await pool.query(`
    SELECT l.chat_id,l.person_id,l.pending_phone,l.flow_step,l.flow_expires_at,
      l.failed_attempts,l.locked_until,p.full_name,p.phone,p.is_admin,p.role,
      p.must_change_password,p.active
    FROM soroush_bot_links l LEFT JOIN people p ON p.id=l.person_id
    WHERE l.chat_id=$1
  `, [String(chatId)]);
  if (!q.rowCount) return null;
  const row = q.rows[0];
  if (!row.person_id || !row.active) return { ...row, user:null };
  return { ...row, user:{
    id: row.person_id, name: row.full_name, phone: row.phone,
    role: (row.is_admin || row.role === "admin") ? "admin" : "user",
    mustChangePassword: row.must_change_password
  }};
}
async function spLogin(chatId, phone, password) {
  const link = await spGetLink(chatId);
  if (link?.locked_until && new Date(link.locked_until).getTime() > Date.now()) {
    return { error: `ورود موقتاً محدود است؛ حدود ${spFa(Math.ceil((new Date(link.locked_until).getTime()-Date.now())/60000))} دقیقه دیگر تلاش کنید.` };
  }
  const normalizedPhone = phoneNorm(phone);
  const q = await pool.query(`SELECT id,full_name,phone,national_id_hash,role,is_admin,must_change_password,active
    FROM people WHERE phone=$1 AND active=TRUE LIMIT 1`, [normalizedPhone]);
  const person = q.rows[0];
  if (!person || !(await bcrypt.compare(String(password), person.national_id_hash))) {
    const attempts = Number(link?.failed_attempts || 0) + 1;
    const locked = attempts >= 5;
    await pool.query(`
      INSERT INTO soroush_bot_links(chat_id,failed_attempts,locked_until)
      VALUES($1,$2,CASE WHEN $3 THEN NOW()+INTERVAL '15 minutes' ELSE NULL END)
      ON CONFLICT(chat_id) DO UPDATE SET failed_attempts=CASE WHEN $3 THEN 0 ELSE $2 END,
        locked_until=CASE WHEN $3 THEN NOW()+INTERVAL '15 minutes' ELSE NULL END,updated_at=NOW()
    `, [String(chatId), attempts, locked]);
    await spClearFlow(chatId);
    return { error: locked
      ? "به‌دلیل ۵ بار ورود ناموفق، ورود شما برای ۱۵ دقیقه محدود شد."
      : "شماره موبایل یا رمز عبور صحیح نیست." };
  }
  await pool.query(`
    INSERT INTO soroush_bot_links(chat_id,person_id,failed_attempts,locked_until)
    VALUES($1,$2,0,NULL)
    ON CONFLICT(chat_id) DO UPDATE SET person_id=EXCLUDED.person_id,
      pending_phone=NULL,flow_step=NULL,flow_expires_at=NULL,failed_attempts=0,
      locked_until=NULL,updated_at=NOW()
  `, [String(chatId), person.id]);
  return { user:{
    id: person.id, name: person.full_name, phone: person.phone,
    role: (person.is_admin || person.role === "admin") ? "admin" : "user",
    mustChangePassword: person.must_change_password
  }};
}
async function spLogout(chatId) {
  await pool.query(`UPDATE soroush_bot_links SET person_id=NULL,pending_phone=NULL,flow_step=NULL,
    flow_expires_at=NULL,updated_at=NOW() WHERE chat_id=$1`, [String(chatId)]);
}
async function spGetDashboard(personId) {
  const personQ = await pool.query(`SELECT id,full_name,phone,role,is_admin,must_change_password,active
    FROM people WHERE id=$1`, [personId]);
  if (!personQ.rowCount || !personQ.rows[0].active) return { error:"حساب شما غیرفعال شده است. با مدیر سامانه تماس بگیرید." };
  const person = personQ.rows[0];
  const isAdmin = Boolean(person.is_admin || person.role === "admin");
  const debtQ = await pool.query(`
    SELECT d.id,e.title,CASE WHEN e.is_legacy THEN NULL ELSE e.event_date END AS event_date,
      d.amount,d.paid_amount,(d.amount-d.paid_amount) AS remaining,d.note
    FROM debts d JOIN events e ON e.id=d.event_id
    WHERE d.person_id=$1 AND d.amount>d.paid_amount
    ORDER BY e.event_date DESC,d.id DESC
  `, [personId]);
  const myTotal = debtQ.rows.reduce((sum,d)=>sum+Number(d.remaining),0);
  let admin = null;
  if (isAdmin) {
    const [sum, people, events] = await Promise.all([
      pool.query("SELECT COALESCE(SUM(amount-paid_amount),0) AS total,COUNT(*) AS debt_count FROM debts WHERE amount>paid_amount"),
      pool.query("SELECT COUNT(*) AS count FROM people WHERE active=TRUE"),
      pool.query("SELECT COUNT(*) AS count FROM events WHERE active=TRUE AND is_legacy=FALSE")
    ]);
    admin = {
      total:Number(sum.rows[0].total), debtCount:Number(sum.rows[0].debt_count),
      peopleCount:Number(people.rows[0].count), eventCount:Number(events.rows[0].count)
    };
  }
  return { user:{
    id:person.id,name:person.full_name,phone:person.phone,
    role:isAdmin?"admin":"user",mustChangePassword:person.must_change_password
  }, debts:debtQ.rows,total:myTotal,admin };
}
function spMyReport(data) {
  const debts = data.debts || [];
  const out = [
    `👤 گزارش مالی ${data.user.name || "کاربر"}`,
    "━━━━━━━━━━━━━━━━━━",
    `💰 مجموع مانده بدهی شما: ${spMoney(data.total)}`,
    `📌 تعداد موارد بدهی: ${spFa(debts.length)}`, ""
  ];
  if (!debts.length) out.push("✅ در حال حاضر بدهی ثبت‌شده و تسویه‌نشده‌ای برای حساب شما وجود ندارد.");
  else debts.forEach((d,i)=>out.push(
    `${spFa(i+1)}. 📍 ${d.title || "بدون عنوان"}`,
    `   📅 تاریخ برنامه: ${spJalali(d.event_date)}`,
    `   💳 مبلغ بدهی: ${spMoney(d.amount)}`,
    `   پرداخت‌شده: ${spMoney(d.paid_amount)}`,
    `   🔴 مانده: ${spMoney(d.remaining)}`, ""
  ));
  out.push("━━━━━━━━━━━━━━━━━━","🌐 مشاهده جزئیات بیشتر و ورود به سامانه:",SITE_PUBLIC_URL);
  return out.join("\n");
}
function spAdminReport(data) {
  const a = data.admin || {};
  return [
    "📊 گزارش کلی سامانه مالی پایگاه شهدای گمنام",
    "━━━━━━━━━━━━━━━━━━",
    `💰 مجموع کل مانده بدهی‌ها: ${spMoney(a.total)}`,
    `🧾 تعداد بدهی‌های باز: ${spFa(a.debtCount || 0)}`,
    `👥 تعداد حساب‌های فعال: ${spFa(a.peopleCount || 0)}`,
    `📅 تعداد برنامه‌های فعال: ${spFa(a.eventCount || 0)}`,
    "",
    "این آمار مستقیماً از دیتابیس اصلی سامانه دریافت شده است.",
    "🌐 جزئیات بیشتر:", SITE_PUBLIC_URL
  ].join("\n");
}
async function spHome(chatId) {
  const link = await spGetLink(chatId);
  if (!link?.user) {
    return spSend(chatId,
      "👋 به ربات سامانه مالی پایگاه شهدای گمنام خوش آمدید.\n\nبرای مشاهده بدهی‌ها با شماره موبایل و رمز فعلی ورود به سایت وارد شوید.\n🔐 ورود فقط در گفتگوی خصوصی ربات انجام می‌شود.\n\n🌐 سایت: " + SITE_PUBLIC_URL,
      spKeyboard([[["🔐 ورود به حساب","login"]],[["🌐 ورود به سایت",null,SITE_PUBLIC_URL]]])
    );
  }
  const role = link.user.role === "admin" ? "مدیر سامانه" : "کاربر";
  let msg = `سلام ${link.user.name} عزیز 🌷\nورود شما موفق است. نوع حساب: ${role}\nاز دکمه‌های زیر استفاده کنید.`;
  if (link.user.mustChangePassword) msg += "\n⚠️ رمز اولیه حساب هنوز تغییر نکرده است؛ برای امنیت بیشتر آن را در سایت تغییر دهید.";
  return spSend(chatId,msg,spMenu(link.user.role === "admin"));
}
async function spHandleMessage(message) {
  const chat = message.chat || {};
  const chatId = String(chat.id || "");
  if (!chatId) return;
  if (chat.type !== "private") {
    return spSend(chatId,"🔐 برای حفظ امنیت، ورود و مشاهده اطلاعات مالی فقط در گفتگوی خصوصی ربات امکان‌پذیر است.");
  }
  const text = String(message.text || "").trim();
  const command = text.toLowerCase();
  const link = await spGetLink(chatId);

  if (["/start","start","شروع","منو","منوی اصلی","/menu"].includes(command)) return spHome(chatId);
  if (["/login","ورود"].includes(command)) {
    await spSetFlow(chatId,"phone");
    return spSend(chatId,"🔐 شماره موبایل ثبت‌شده در سامانه را ارسال کنید.\nنمونه: 09123456789",spKeyboard([[["انصراف","cancel"]]]));
  }
  if (["/logout","خروج"].includes(command)) {
    await spLogout(chatId);
    return spSend(chatId,"از حساب خارج شدید.",spKeyboard([[["🔐 ورود مجدد","login"]],[["🌐 سایت",null,SITE_PUBLIC_URL]]]));
  }

  if (link?.flow_step) {
    if (!link.flow_expires_at || new Date(link.flow_expires_at).getTime() < Date.now()) {
      await spClearFlow(chatId);
      return spSend(chatId,"زمان ورود به پایان رسید. دوباره دکمه ورود را بزنید.",spKeyboard([[["🔐 ورود","login"]]]));
    }
    if (link.flow_step === "phone") {
      const phone = phoneNorm(text);
      if (phone.length < 10 || phone.length > 13) return spSend(chatId,"شماره موبایل معتبر نیست؛ دوباره وارد کنید.");
      await spSetFlow(chatId,"password",phone);
      await spDeleteIncoming(chatId,message.message_id);
      return spSend(chatId,"اکنون رمز فعلی ورود به سایت را ارسال کنید.\nاگر رمز سایت را تغییر داده‌اید، همان رمز جدید را وارد کنید.\n\n⚠️ پس از دریافت رمز، ربات تلاش می‌کند پیام آن را از گفتگو حذف کند.",spKeyboard([[["انصراف","cancel"]]]));
    }
    if (link.flow_step === "password") {
      const lock = link.locked_until && new Date(link.locked_until).getTime() > Date.now();
      await spDeleteIncoming(chatId,message.message_id);
      if (lock) return spSend(chatId,`ورود موقتاً محدود است؛ حدود ${spFa(Math.ceil((new Date(link.locked_until).getTime()-Date.now())/60000))} دقیقه دیگر تلاش کنید.`);
      const result = await spLogin(chatId,link.pending_phone,text);
      if (result.error) return spSend(chatId,result.error+"\nبرای تلاش دوباره، دکمه ورود را بزنید.",spKeyboard([[["🔐 تلاش دوباره","login"]]]));
      const data = await spGetDashboard(result.user.id);
      if (data.error) return spSend(chatId,data.error);
      await spSend(chatId,"✅ ورود با موفقیت انجام شد.",spMenu(result.user.role === "admin"));
      await spSend(chatId,spMyReport(data),spMenu(result.user.role === "admin"));
      if (result.user.mustChangePassword) await spSend(chatId,"⚠️ رمز اولیه حساب هنوز تغییر نکرده است. پیشنهاد می‌شود آن را در سایت تغییر دهید:\n"+SITE_PUBLIC_URL);
      return;
    }
  }
  if (["راهنما","/help"].includes(command)) {
    return spSend(chatId,"راهنمای ربات:\n۱) ورود با شماره موبایل و رمز فعلی سایت\n۲) مشاهده مجموع و جزئیات بدهی خود\n۳) مدیران می‌توانند مجموع بدهی کل را ببینند\n🌐 جزئیات بیشتر: "+SITE_PUBLIC_URL,
      spKeyboard([[["🔐 ورود","login"]],[["🌐 سایت",null,SITE_PUBLIC_URL]]]));
  }
  return spHome(chatId);
}
async function spHandleCallback(query) {
  const callbackId = query.id;
  const message = query.message || {};
  const chat = message.chat || {};
  const chatId = String(chat.id || "");
  if (callbackId) {
    spApi("answerCallbackQuery",{callback_query_id:String(callbackId)}).catch(e=>console.warn("Soroush callback acknowledgement failed:",e.message));
  }
  if (!chatId) return;
  if (chat.type !== "private") return;
  const action = String(query.data || "").toLowerCase();
  if (action === "cancel") {
    await spClearFlow(chatId);
    const link = await spGetLink(chatId);
    return spSend(chatId,"عملیات لغو شد.",spMenu(link?.user?.role === "admin"));
  }
  if (action === "login") {
    await spSetFlow(chatId,"phone");
    return spSend(chatId,"🔐 شماره موبایل ثبت‌شده در سامانه را ارسال کنید.\nاطلاعات ورود را فقط در گفتگوی خصوصی ربات ارسال کنید.",spKeyboard([[["انصراف","cancel"]]]));
  }
  if (action === "logout") {
    await spLogout(chatId);
    return spSend(chatId,"از حساب خارج شدید.",spKeyboard([[["🔐 ورود مجدد","login"]],[["🌐 سایت",null,SITE_PUBLIC_URL]]]));
  }
  if (action === "website") return spSend(chatId,"🌐 ورود و مشاهده جزئیات کامل:\n"+SITE_PUBLIC_URL);
  if (["my_debts","refresh","admin_total"].includes(action)) {
    const link = await spGetLink(chatId);
    if (!link?.user) return spSend(chatId,"ابتدا وارد حساب خود شوید.",spKeyboard([[["🔐 ورود","login"]]]));
    const data = await spGetDashboard(link.user.id);
    if (data.error) return spSend(chatId,data.error,spKeyboard([[["🔐 ورود","login"]]]));
    if (action === "admin_total") {
      if (data.user.role !== "admin") return spSend(chatId,"⛔ این بخش فقط برای مدیران سامانه فعال است.");
      return spSend(chatId,spAdminReport(data),spMenu(true));
    }
    return spSend(chatId,spMyReport(data),spMenu(data.user.role === "admin"));
  }
}
async function spWebhookHandler(req,res) {
  // Acknowledge quickly. Soroush retries webhook deliveries when it receives a non-2xx response.
  res.status(200).json({ ok:true });
  const update = req.body || {};
  setImmediate(async () => {
    try {
      if (update.update_id !== undefined && update.update_id !== null) {
        const inserted = await pool.query(
          "INSERT INTO soroush_bot_updates(update_id) VALUES($1) ON CONFLICT DO NOTHING RETURNING update_id",
          [String(update.update_id)]
        );
        if (!inserted.rowCount) return;
      }
      if (update.callback_query) await spHandleCallback(update.callback_query);
      else if (update.message) await spHandleMessage(update.message);
    } catch (e) {
      console.error("Soroush webhook processing failed:",e.message);
    }
  });
}
if (SOROUSH_TOKEN && SOROUSH_WEBHOOK_PATH) {
  app.post(SOROUSH_WEBHOOK_PATH, spWebhookHandler);
}
async function registerSoroushWebhook() {
  if (!SOROUSH_TOKEN) {
    console.log("Soroush bot disabled: SOROUSH_BOT_TOKEN is not configured.");
    return;
  }
  if (!SITE_PUBLIC_URL.startsWith("https://")) throw new Error("SITE_URL باید آدرس HTTPS باشد.");
  console.log("Checking Soroush Plus bot token and registering webhook...");
  const me = await spApi("getMe",{});
  console.log("Soroush Plus bot token verified.", {
    botId: me.id ? String(me.id) : undefined,
    username: me.username || undefined,
    webhookHost: new URL(SITE_PUBLIC_URL).host
  });
  await spEnsureTables();
  await spApi("setWebhook",{
    url: SITE_PUBLIC_URL + SOROUSH_WEBHOOK_PATH,
    max_connections: 20,
    allowed_updates: JSON.stringify(["message","callback_query"])
  });
  console.log("Soroush Plus webhook registered successfully.");
}
// -------------------------------------------------------------------------------
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "خطای داخلی سرور." });
});

initDb().then(() => {
  const server = app.listen(process.env.PORT || 3000, () => {
    console.log("Samane Mali Paygah is running");
    registerSoroushWebhook().catch(err => console.error("Soroush webhook setup failed:", {
      message: err.message, name: err.name, cause: err.cause ? {
        code: err.cause.code || null, name: err.cause.name || null, message: err.cause.message || null
      } : null, stack: err.stack
    }));
  });
}).catch(err => { console.error("Database initialization failed:", err); process.exit(1); });
