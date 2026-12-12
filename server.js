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


// ---------------- Rubika bot (Webhook; no separate worker required) ----------------
const crypto = require("crypto");
const RUBIKA_TOKEN = String(process.env.RUBIKA_BOT_TOKEN || "").trim();
const RUBIKA_API_BASE = String(process.env.RUBIKA_API_BASE || "https://botapi.rubika.ir/v3").replace(/\/$/, "");
const SITE_PUBLIC_URL = String(process.env.SITE_URL || "https://mali-me0f.onrender.com").replace(/\/$/, "");
const RUBIKA_WEBHOOK_KEY = RUBIKA_TOKEN
  ? crypto.createHash("sha256").update("paygah-rubika-webhook:" + RUBIKA_TOKEN).digest("hex")
  : "";
const rubikaSessions = new Map();
const rubikaFlows = new Map();
const rubikaFailures = new Map();
const rubikaSeen = new Set();
const rubikaChatTypeCache = new Map();

const rbDigits = value => String(value ?? "").replace(/[۰-۹]/g, d => "۰۱۲۳۴۵۶۷۸۹".indexOf(d)).replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d));
const rbFa = value => rbDigits(value).replace(/[0-9]/g, d => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]);
const rbMoney = value => rbFa(Math.round(Number(value) || 0).toLocaleString("en-US")) + " تومان";
function rbJalali(value) {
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
    return rbFa(`${String(jy).padStart(4,"0")}/${String(jm).padStart(2,"0")}/${String(jd).padStart(2,"0")}`);
  } catch { return String(value); }
}
function rbKeypad(rows) {
  return { rows: rows.map(row => ({ buttons: row.map(([button_text, id]) => ({ id, type: "Simple", button_text })) })) };
}
function rbMenu(isAdmin=false) {
  const rows = [[ ["💳 مشاهده بدهی من", "MY_DEBTS"], ["🔄 بروزرسانی", "REFRESH"] ]];
  if (isAdmin) rows.push([["📊 مجموع بدهی کل", "ADMIN_TOTAL"]]);
  rows.push([["🌐 ورود به سایت", "WEBSITE"], ["🚪 خروج", "LOGOUT"]]);
  return rbKeypad(rows);
}
async function rbApi(method, payload={}) {
  if (!RUBIKA_TOKEN) throw new Error("RUBIKA_BOT_TOKEN تنظیم نشده است.");
  let response;
  try {
    response = await fetch(`${RUBIKA_API_BASE}/${RUBIKA_TOKEN}/${method}`, {
      method: "POST", headers: { "Content-Type": "application/json", "User-Agent": "PaygahMaliRubikaBot/1.1" },
      body: JSON.stringify(payload), signal: AbortSignal.timeout(25000)
    });
  } catch (error) {
    const cause = error.cause || {};
    console.error(`Rubika network request failed (${method})`, {
      apiHost: (() => { try { return new URL(RUBIKA_API_BASE).host; } catch { return "invalid-api-base"; } })(),
      errorName: error.name, errorMessage: error.message,
      causeCode: cause.code || null, causeName: cause.name || null,
      causeMessage: cause.message || null
    });
    throw error;
  }
  const raw = await response.text();
  let body;
  try { body = JSON.parse(raw); }
  catch { throw new Error(`Rubika ${method} returned non-JSON response (HTTP ${response.status}).`); }
  if (!response.ok || body.status !== "OK") {
    throw new Error(`Rubika ${method} rejected request: HTTP ${response.status}; status=${body.status || "missing"}; description=${body.description || body.message || "none"}`);
  }
  return body.data || {};
}
async function rbSend(chatId, text, inlineKeypad) {
  const payload = { chat_id: String(chatId), text: String(text) };
  if (inlineKeypad) payload.inline_keypad = inlineKeypad;
  return rbApi("sendMessage", payload);
}
// Rubika Chat model exposes chat_type: User | Bot | Group | Channel.
// Financial login is allowed only in a direct user chat.
async function rbIsPrivateChat(chatId) {
  const id = String(chatId || "");
  if (!id) return false;
  const cached = rubikaChatTypeCache.get(id);
  if (cached && cached.until > Date.now()) return cached.type === "User";
  const result = await rbApi("getChat", { chat_id: id });
  const chat = result.chat || result;
  const type = String(chat.chat_type || "");
  rubikaChatTypeCache.set(id, { type, until: Date.now() + 10 * 60 * 1000 });
  if (rubikaChatTypeCache.size > 2000) {
    for (const [key, value] of rubikaChatTypeCache) if (value.until <= Date.now()) rubikaChatTypeCache.delete(key);
    if (rubikaChatTypeCache.size > 2000) rubikaChatTypeCache.clear();
  }
  return type === "User";
}
function rbClose(chatId) {
  const session = rubikaSessions.get(chatId);
  rubikaSessions.delete(chatId); rubikaFlows.delete(chatId);
  if (session?.cookie) fetch(SITE_PUBLIC_URL + "/api/auth/logout", { method: "POST", headers: { Cookie: session.cookie }, signal: AbortSignal.timeout(8000) }).catch(()=>{});
}
function rbGetCookie(headers) {
  const all = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [headers.get("set-cookie") || ""];
  const match = all.join("; ").match(/(?:^|[,; ]+)connect\.sid=([^;]+)/);
  return match ? `connect.sid=${match[1]}` : "";
}
async function rbSiteLogin(chatId, phone, password) {
  const response = await fetch(SITE_PUBLIC_URL + "/api/auth/login", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone, password }), signal: AbortSignal.timeout(25000)
  });
  const body = await response.json().catch(()=>({}));
  if (response.status === 401) return { error: "شماره موبایل یا رمز عبور صحیح نیست." };
  if (response.status === 429) return { error: "تعداد تلاش‌های ورود زیاد است؛ کمی بعد دوباره تلاش کنید." };
  if (!response.ok) return { error: body.error || "ورود به سایت انجام نشد." };
  const cookie = rbGetCookie(response.headers);
  if (!cookie || !body.user?.id) return { error: "سایت نشست ورود معتبری برنگرداند." };
  const dash = await fetch(SITE_PUBLIC_URL + "/api/dashboard", { headers: { Cookie: cookie }, signal: AbortSignal.timeout(25000) });
  const data = await dash.json().catch(()=>({}));
  if (!dash.ok) return { error: data.error || "دریافت گزارش از سایت ممکن نشد." };
  rbClose(chatId);
  rubikaSessions.set(chatId, { cookie, user: body.user, loggedAt: Date.now() });
  return { data, user: body.user };
}
async function rbDashboard(chatId) {
  const session = rubikaSessions.get(chatId);
  if (!session) return { error: "ابتدا وارد حساب خود شوید." };
  if (Date.now() - session.loggedAt > 12*60*60*1000) { rbClose(chatId); return { error: "اعتبار ورود پایان یافته؛ دوباره وارد شوید." }; }
  const response = await fetch(SITE_PUBLIC_URL + "/api/dashboard", { headers: { Cookie: session.cookie }, signal: AbortSignal.timeout(25000) });
  const data = await response.json().catch(()=>({}));
  if (response.status === 401 || response.status === 403) { rbClose(chatId); return { error: "نشست ورود منقضی شده یا دسترسی حساب تغییر کرده است؛ دوباره وارد شوید." }; }
  if (!response.ok) return { error: data.error || "دریافت اطلاعات از سایت ناموفق بود." };
  return { data, session };
}
function rbMyReport(session, data) {
  const isAdmin = session.user.role === "admin";
  const debts = isAdmin ? (data.myDebts || []) : (data.debts || []);
  const total = isAdmin ? (data.myTotal || 0) : (data.total || 0);
  const out = [`👤 گزارش مالی ${session.user.name || "کاربر"}`, "━━━━━━━━━━━━━━━━━━", `💰 مجموع مانده بدهی شما: ${rbMoney(total)}`, `📌 تعداد موارد بدهی: ${rbFa(debts.length)}`, ""];
  if (!debts.length) out.push("✅ در حال حاضر بدهی ثبت‌شده و تسویه‌نشده‌ای برای حساب شما وجود ندارد.");
  else debts.forEach((d,i)=>out.push(`${rbFa(i+1)}. 📍 ${d.title || "بدون عنوان"}`, `   📅 تاریخ برنامه: ${rbJalali(d.event_date)}`, `   💳 مبلغ بدهی: ${rbMoney(d.amount)}`, `   پرداخت‌شده: ${rbMoney(d.paid_amount)}`, `   🔴 مانده: ${rbMoney(d.remaining)}`, ""));
  out.push("━━━━━━━━━━━━━━━━━━", "🌐 برای مشاهده جزئیات بیشتر به سایت مراجعه کنید:", SITE_PUBLIC_URL);
  return out.join("\n");
}
function rbAdminReport(data) {
  return ["📊 گزارش کلی سامانه مالی", "━━━━━━━━━━━━━━━━━━", `💰 مجموع کل مانده بدهی‌ها: ${rbMoney(data.total)}`, `🧾 تعداد بدهی‌های باز: ${rbFa(data.debtCount || 0)}`, `👥 تعداد حساب‌های فعال: ${rbFa(data.peopleCount || 0)}`, `📅 تعداد برنامه‌های فعال: ${rbFa(data.eventCount || 0)}`, "", "این آمار مستقیماً از سامانه مالی دریافت شده است.", "🌐 برای مشاهده جزئیات بیشتر به سایت مراجعه کنید:", SITE_PUBLIC_URL].join("\n");
}
async function rbHome(chatId) {
  const session = rubikaSessions.get(chatId);
  if (!session) return rbSend(chatId, "👋 به ربات سامانه مالی پایگاه شهدای گمنام خوش آمدید.\n\nبرای مشاهده بدهی‌ها با شماره موبایل و رمز فعلی سایت وارد شوید.\n🔐 اطلاعات ورود را فقط در گفتگوی خصوصی ربات ارسال کنید.\n\n🌐 سایت: " + SITE_PUBLIC_URL, rbKeypad([[ ["🔐 ورود به حساب", "LOGIN"] ], [["🌐 ورود به سایت", "WEBSITE"]]]));
  const role = session.user.role === "admin" ? "مدیر سامانه" : "کاربر";
  let msg = `سلام ${session.user.name || "کاربر"} عزیز 🌷\nورود شما موفق بود. نوع حساب: ${role}\nاز دکمه‌های زیر استفاده کنید.\n🌐 جزئیات بیشتر: ${SITE_PUBLIC_URL}`;
  if (session.user.mustChangePassword) msg += "\n⚠️ رمز اولیه حساب هنوز تغییر نکرده است؛ برای امنیت بیشتر آن را در سایت تغییر دهید.";
  return rbSend(chatId, msg, rbMenu(session.user.role === "admin"));
}
function rbFail(chatId) {
  const f = rubikaFailures.get(chatId) || { count: 0, until: 0 };
  f.count++;
  if (f.count >= 5) { f.count = 0; f.until = Date.now() + 15*60*1000; }
  rubikaFailures.set(chatId, f);
}
async function rbHandle(raw, kind) {
  // ReceiveUpdate carries an Update object; ReceiveInlineMessage carries
  // an InlineMessage object. They are distinct models in Rubika Bot API.
  const update = kind === "update" ? (raw.update || raw) : null;
  if (update && update.type && !["NewMessage", "StartedBot"].includes(update.type)) return;

  const message = kind === "inline"
    ? (raw.inline_message || raw)
    : (update?.new_message || null);
  const chatId = String((kind === "inline" ? message?.chat_id : update?.chat_id) || message?.chat_id || "");
  if (!chatId) return;

  if (update?.type === "StartedBot" && !message) {
    if (await rbIsPrivateChat(chatId)) return rbHome(chatId);
    return;
  }
  if (!message) return;
  if (message.sender_type && message.sender_type !== "User") return;

  // Never ask for credentials in groups or channels.
  let isPrivate = false;
  try { isPrivate = await rbIsPrivateChat(chatId); }
  catch (e) {
    console.error("Rubika getChat failed; refusing to process message", {
      chatId, message: e.message, code: e.cause?.code || null
    });
    return;
  }
  if (!isPrivate) {
    const warnKey = `non-private:${chatId}`;
    if (!rubikaSeen.has(warnKey)) {
      rubikaSeen.add(warnKey);
      await rbSend(chatId, "🔒 برای حفظ امنیت اطلاعات مالی، ورود و مشاهده بدهی فقط در گفتگوی خصوصی با ربات امکان‌پذیر است.");
    }
    return;
  }

  const messageId = String(message.message_id || "");
  if (messageId) {
    const key = `${kind}:${messageId}`;
    if (rubikaSeen.has(key)) return;
    rubikaSeen.add(key);
    if (rubikaSeen.size > 4000) rubikaSeen.clear();
  }

  const text = String(message.text || "");
  const action = String(message.aux_data?.button_id || "").toUpperCase();
  if (action === "CANCEL") { rubikaFlows.delete(chatId); return rbSend(chatId, "عملیات لغو شد.", rbMenu(rubikaSessions.get(chatId)?.user.role === "admin")); }
  if (action === "LOGIN") { rubikaFlows.set(chatId,{step:"phone",created:Date.now()}); return rbSend(chatId,"🔐 شماره موبایل ثبت‌شده در سایت را ارسال کنید.\nنمونه: 09123456789\nاطلاعات را فقط در گفتگوی خصوصی ربات ارسال کنید.",rbKeypad([[ ["انصراف","CANCEL"] ]])); }
  if (action === "WEBSITE") return rbSend(chatId,"🌐 برای ورود و مشاهده جزئیات کامل به سایت مراجعه کنید:\n"+SITE_PUBLIC_URL);
  if (action === "LOGOUT" || ["/logout","خروج"].includes(text.trim().toLowerCase())) { rbClose(chatId); return rbSend(chatId,"از حساب خارج شدید.",rbKeypad([[ ["🔐 ورود مجدد","LOGIN"] ],[["🌐 سایت","WEBSITE"]]])); }
  if (["MY_DEBTS","REFRESH","ADMIN_TOTAL"].includes(action)) {
    const result = await rbDashboard(chatId);
    if (result.error) return rbSend(chatId,result.error,rbKeypad([[ ["🔐 ورود","LOGIN"] ]]));
    if (action === "ADMIN_TOTAL") {
      if (result.session.user.role !== "admin") return rbSend(chatId,"⛔ این بخش فقط برای مدیران سامانه فعال است.");
      return rbSend(chatId,rbAdminReport(result.data),rbMenu(true));
    }
    return rbSend(chatId,rbMyReport(result.session,result.data),rbMenu(result.session.user.role === "admin"));
  }

  const flow = rubikaFlows.get(chatId);
  if (flow) {
    if (Date.now() - flow.created > 10*60*1000) { rubikaFlows.delete(chatId); return rbSend(chatId,"زمان ورود به پایان رسید. دوباره تلاش کنید.",rbKeypad([[ ["🔐 ورود","LOGIN"] ]])); }
    if (flow.step === "phone") {
      const phone = rbDigits(text).replace(/\D/g, "");
      if (phone.length < 10 || phone.length > 13) return rbSend(chatId,"شماره موبایل معتبر نیست؛ دوباره وارد کنید.");
      flow.step = "password"; flow.phone = phone; flow.created = Date.now();
      return rbSend(chatId,"اکنون رمز فعلی ورود به سایت را ارسال کنید. اگر رمز سایت را تغییر داده‌اید، همان رمز جدید را وارد کنید.\n⚠️ رمز را در گروه ارسال نکنید.",rbKeypad([[ ["انصراف","CANCEL"] ]]));
    }
    if (flow.step === "password") {
      const failure = rubikaFailures.get(chatId);
      if (failure?.until > Date.now()) return rbSend(chatId,`ورود موقتاً محدود است؛ حدود ${rbFa(Math.ceil((failure.until-Date.now())/60000))} دقیقه دیگر تلاش کنید.`);
      rubikaFlows.delete(chatId);
      try {
        const result = await rbSiteLogin(chatId,flow.phone,text);
        if (result.error) { rbFail(chatId); return rbSend(chatId,result.error+"\nبرای تلاش دوباره دکمه ورود را بزنید.",rbKeypad([[ ["🔐 تلاش دوباره","LOGIN"] ]])); }
        rubikaFailures.delete(chatId);
        const session = rubikaSessions.get(chatId);
        await rbSend(chatId,"✅ ورود با موفقیت انجام شد.",rbMenu(session.user.role === "admin"));
        await rbSend(chatId,rbMyReport(session,result.data),rbMenu(session.user.role === "admin"));
        if (session.user.mustChangePassword) await rbSend(chatId,"⚠️ رمز اولیه حساب هنوز تغییر نکرده است. پیشنهاد می‌شود آن را در سایت تغییر دهید:\n"+SITE_PUBLIC_URL);
      } catch (e) { console.error("Rubika site login failed:",e.message); await rbSend(chatId,"ارتباط با سایت برقرار نشد یا پاسخ نامعتبر بود. چند دقیقه دیگر دوباره تلاش کنید."); }
      return;
    }
  }

  const command = text.trim().toLowerCase();
  if (["/start","start","شروع","منو","منوی اصلی","/menu"].includes(command)) return rbHome(chatId);
  if (["/login","ورود"].includes(command)) { rubikaFlows.set(chatId,{step:"phone",created:Date.now()}); return rbSend(chatId,"شماره موبایل ثبت‌شده در سایت را ارسال کنید.",rbKeypad([[ ["انصراف","CANCEL"] ]])); }
  if (["/help","راهنما"].includes(command)) return rbSend(chatId,"راهنمای ربات:\n۱) ورود با شماره موبایل و رمز فعلی سایت\n۲) مشاهده مجموع و جزئیات بدهی خود\n۳) مدیران می‌توانند مجموع بدهی کل را ببینند\n🌐 جزئیات بیشتر: "+SITE_PUBLIC_URL,rbKeypad([[ ["🔐 ورود","LOGIN"] ],[["🌐 سایت","WEBSITE"]]]));
  if (!rubikaSessions.has(chatId)) return rbHome(chatId);
  return rbSend(chatId,"از دکمه‌های زیر استفاده کنید.",rbMenu(rubikaSessions.get(chatId).user.role === "admin"));
}
function rbWebhookHandler(kind) {
  return (req,res) => {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    console.log("Rubika webhook received", {
      endpoint: kind,
      topLevelKeys: Object.keys(body),
      updateType: body.update?.type || body.type || null,
      hasNewMessage: !!(body.update?.new_message || body.new_message),
      hasInlineMessage: !!(body.inline_message || (kind === "inline" && body.message))
    });
    // Acknowledge quickly; process asynchronously to prevent webhook retries.
    res.status(200).json({ status: "ok" });
    setImmediate(() => rbHandle(body,kind).catch(e=>console.error("Rubika webhook processing failed:", {
      endpoint: kind, message: e.message, name: e.name, code: e.cause?.code || null
    })));
  };
}
if (RUBIKA_TOKEN) {
  app.post(`/api/rubika/${RUBIKA_WEBHOOK_KEY}/update`, rbWebhookHandler("update"));
  app.post(`/api/rubika/${RUBIKA_WEBHOOK_KEY}/inline`, rbWebhookHandler("inline"));
}
async function registerRubikaWebhooks() {
  if (!RUBIKA_TOKEN) { console.log("Rubika bot disabled: RUBIKA_BOT_TOKEN is not configured."); return; }
  const parsedSite = new URL(SITE_PUBLIC_URL);
  if (parsedSite.protocol !== "https:") throw new Error("SITE_URL باید آدرس عمومی HTTPS باشد.");
  const base = SITE_PUBLIC_URL + `/api/rubika/${RUBIKA_WEBHOOK_KEY}`;
  console.log("Starting Rubika webhook registration", {
    apiHost: (() => { try { return new URL(RUBIKA_API_BASE).host; } catch { return "invalid-api-base"; } })(),
    siteHost: (() => { try { return new URL(SITE_PUBLIC_URL).host; } catch { return "invalid-site-url"; } })(),
    tokenConfigured: true
  });
  console.log("Checking Rubika bot token with getMe...");
  await rbApi("getMe", {});
  console.log("Rubika getMe succeeded; registering ReceiveUpdate...");
  await rbApi("updateBotEndpoints", { url: base + "/update", type: "ReceiveUpdate" });
  console.log("Rubika ReceiveUpdate endpoint registered; registering ReceiveInlineMessage...");
  await rbApi("updateBotEndpoints", { url: base + "/inline", type: "ReceiveInlineMessage" });
  console.log("Rubika webhook endpoints registered.");
}
// -------------------------------------------------------------------------------

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "خطای داخلی سرور." });
});

initDb().then(() => {
  const server = app.listen(process.env.PORT || 3000, () => {
    console.log("Samane Mali Paygah is running");
    registerRubikaWebhooks().catch(err => console.error("Rubika webhook registration failed:", {
      message: err.message, name: err.name, cause: err.cause ? {
        code: err.cause.code || null, name: err.cause.name || null, message: err.cause.message || null
      } : null, stack: err.stack
    }));
  });
}).catch(err => { console.error("Database initialization failed:", err); process.exit(1); });
