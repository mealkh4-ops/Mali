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
}

function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "ابتدا وارد سامانه شوید." });
  next();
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
    pool.query("SELECT COALESCE(SUM(amount-paid_amount),0) AS total, COUNT(*) AS debt_count FROM debts"),
    pool.query("SELECT COUNT(*) AS count FROM people WHERE active=TRUE"),
    pool.query("SELECT COUNT(*) AS count FROM events WHERE active=TRUE AND is_legacy=FALSE"),
    pool.query(`SELECT p.id,p.full_name,p.phone,COALESCE(SUM(d.amount-d.paid_amount),0) AS total
      FROM people p JOIN debts d ON d.person_id=p.id WHERE p.active=TRUE
      GROUP BY p.id ORDER BY total DESC LIMIT 10`)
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
    WHERE d.event_id=$1 AND e.is_legacy=FALSE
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
    JOIN events e ON e.id=d.event_id ORDER BY remaining DESC,p.full_name`);
  res.json(q.rows);
});
app.patch("/api/admin/debts/:id/payment", requireAdmin, async (req, res) => {
  const paid = money(req.body.paidAmount);
  const q = await pool.query("UPDATE debts SET paid_amount=$1 WHERE id=$2 AND $1<=amount RETURNING *", [paid,req.params.id]);
  if (!q.rowCount) return res.status(400).json({ error: "مبلغ پرداختی نامعتبر است." });
  res.json(q.rows[0]);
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

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "خطای داخلی سرور." });
});

initDb().then(() => {
  app.listen(process.env.PORT || 3000, () => console.log("Samane Mali Paygah is running"));
}).catch(err => { console.error("Database initialization failed:", err); process.exit(1); });
