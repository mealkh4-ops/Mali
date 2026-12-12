
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const moment = require('jalali-moment');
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
  ssl: process.env.DATABASE_URL &&
       !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false }
    : false
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 }
});

app.set("trust proxy", 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 12
  }
}));

app.use(express.static(path.join(__dirname, "public")));
function toJalali(date) {
  if (!date) return null;

  return moment(date).locale('fa').format('jYYYY/jMM/jDD');
}
app.use("/api/auth/login", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 12,
  standardHeaders: true,
  legacyHeaders: false
}));

const norm = v =>
  String(v ?? "")
    .replace(/[۰-۹]/g, d => "۰۱۲۳۴۵۶۷۸۹".indexOf(d))
    .replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d))
    .trim();

const digits = v => norm(v).replace(/\D/g, "");
const phoneNorm = v => digits(v);
const nationalNorm = v => digits(v).replace(/^0+/, "");
const money = v => Math.max(0, Math.round(Number(v) || 0));

async function initDb() {

  await pool.query(`
    CREATE TABLE IF NOT EXISTS people (
      id BIGSERIAL PRIMARY KEY,
      full_name TEXT NOT NULL,
      phone TEXT UNIQUE NOT NULL,
      national_id_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user'
        CHECK(role IN ('user','admin')),
      must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_login_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS login_history (
      id BIGSERIAL PRIMARY KEY,
      person_id BIGINT NOT NULL REFERENCES people(id),
      logged_in_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS login_history_person_idx ON login_history(person_id);
    CREATE INDEX IF NOT EXISTS login_history_time_idx ON login_history(logged_in_at DESC);

    CREATE TABLE IF NOT EXISTS events (
      id BIGSERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      event_date DATE NOT NULL,
      default_amount BIGINT NOT NULL DEFAULT 0,
      description TEXT DEFAULT '',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS debts (
      id BIGSERIAL PRIMARY KEY,
      person_id BIGINT NOT NULL REFERENCES people(id),
      event_id BIGINT NOT NULL REFERENCES events(id),
      amount BIGINT NOT NULL CHECK(amount >= 0),
      paid_amount BIGINT NOT NULL DEFAULT 0 CHECK(paid_amount >= 0),
      note TEXT DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(person_id, event_id),
      CHECK(paid_amount <= amount)
    );

    CREATE INDEX IF NOT EXISTS debts_person_idx
      ON debts(person_id);

    CREATE INDEX IF NOT EXISTS debts_event_idx
      ON debts(event_id);
  `);

  await pool.query(`ALTER TABLE people ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ`);

  // =====================================
  // ساخت خودکار حساب مدیر بدون Shell
  // =====================================

  const adminPhone = phoneNorm(process.env.ADMIN_PHONE);
  const adminPassword = process.env.ADMIN_PASSWORD;

  if (adminPhone && adminPassword) {

    if (adminPassword.length < 12) {
      throw new Error(
        "ADMIN_PASSWORD must contain at least 12 characters"
      );
    }

    const existing = await pool.query(
      "SELECT id, role FROM people WHERE phone = $1",
      [adminPhone]
    );

    if (existing.rowCount === 0) {

      const hash = await bcrypt.hash(adminPassword, 12);

      await pool.query(`
        INSERT INTO people (
          full_name,
          phone,
          national_id_hash,
          role,
          must_change_password
        )
        VALUES ($1, $2, $3, 'admin', FALSE)
        ON CONFLICT (phone) DO NOTHING
      `, [
        process.env.ADMIN_NAME || "مدیر سامانه",
        adminPhone,
        hash
      ]);

      console.log("Admin account created successfully.");

    } else {

      await pool.query(`
        UPDATE people
        SET role = 'admin', active = TRUE
        WHERE phone = $1
      `, [adminPhone]);

      console.log("Admin account already exists.");
    }

  } else {
    console.log("Admin environment variables are not configured.");
  }
}

async function requireAuth(req, res, next) {
  try {
    if (!req.session.user) {
      return res.status(401).json({ error: "ابتدا وارد سامانه شوید." });
    }
    const q=await pool.query("SELECT active FROM people WHERE id=$1",[req.session.user.id]);
    if(!q.rowCount || !q.rows[0].active) {
      req.session.destroy(()=>{});
      return res.status(401).json({error:"حساب کاربری غیرفعال است؛ دوباره وارد شوید."});
    }
    next();
  } catch(e) { next(e); }
}

async function requireAdmin(req, res, next) {
  try {
    if (!req.session.user || req.session.user.role !== "admin") {
      return res.status(403).json({ error: "دسترسی مدیر لازم است." });
    }
    const q=await pool.query("SELECT role,active FROM people WHERE id=$1",[req.session.user.id]);
    if(!q.rowCount || !q.rows[0].active || q.rows[0].role!=="admin") {
      req.session.destroy(()=>{});
      return res.status(403).json({error:"دسترسی مدیر برای این حساب فعال نیست."});
    }
    next();
  } catch(e) { next(e); }
}

const publicUser = u => ({
  id: u.id,
  name: u.full_name,
  phone: u.phone,
  role: u.role,
  mustChangePassword: u.must_change_password
});

// =====================================
// Authentication
// =====================================

app.post("/api/auth/login", async (req, res) => {
  try {
    const phone = phoneNorm(req.body.phone);
    const password = String(req.body.password || "");

    if (!phone || !password) {
      return res.status(400).json({
        error: "شماره موبایل و رمز عبور را وارد کنید."
      });
    }

    const q = await pool.query(
      "SELECT * FROM people WHERE phone=$1 AND active=TRUE",
      [phone]
    );

    const user = q.rows[0];

    if (!user ||
        !(await bcrypt.compare(password, user.national_id_hash))) {
      return res.status(401).json({
        error: "شماره موبایل یا رمز عبور اشتباه است."
      });
    }

    await pool.query('UPDATE people SET last_login_at=NOW() WHERE id=$1', [user.id]);
    await pool.query('INSERT INTO login_history(person_id) VALUES($1)', [user.id]);

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({ error: "خطا در ایجاد نشست." });
      }

      req.session.user = publicUser(user);

      req.session.save(err => {
        if (err) {
          return res.status(500).json({ error: "خطا در ذخیره نشست." });
        }

        res.json({ user: req.session.user });
      });
    });

  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "خطا در ورود." });
  }
});

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

app.get("/api/auth/me", (req, res) => {
  res.json({ user: req.session.user || null });
});

app.post("/api/auth/change-password", requireAuth, async (req, res) => {
  const password = String(req.body.password || "");

  if (password.length < 10) {
    return res.status(400).json({
      error: "رمز جدید باید حداقل ۱۰ کاراکتر باشد."
    });
  }

  const hash = await bcrypt.hash(password, 12);

  await pool.query(
    `UPDATE people
     SET national_id_hash=$1, must_change_password=FALSE
     WHERE id=$2`,
    [hash, req.session.user.id]
  );

  req.session.user.mustChangePassword = false;

  res.json({ ok: true });
});

// =====================================
// User dashboard
// =====================================

app.get("/api/dashboard", requireAuth, async (req, res) => {

  const uid = req.session.user.id;
  const isAdmin = req.session.user.role === "admin";

  if (!isAdmin) {

    const q = await pool.query(`
      SELECT
        d.id,
        e.title,
        e.event_date,
        d.amount,
        d.paid_amount,
        (d.amount-d.paid_amount) AS remaining,
        d.note
      FROM debts d
      JOIN events e ON e.id=d.event_id
      WHERE d.person_id=$1
      ORDER BY e.event_date DESC, d.id DESC
    `, [uid]);

    const total = q.rows.reduce(
      (s, x) => s + Number(x.remaining), 0
    );

    return res.json({
      debts: q.rows,
      total,
      count: q.rows.length
    });
  }

  const [sum, people, events, top] = await Promise.all([

    pool.query(`
      SELECT
        COALESCE(SUM(amount-paid_amount),0) AS total,
        COUNT(*) AS debt_count
      FROM debts
    `),

    pool.query(`
      SELECT COUNT(*) AS count
      FROM people
      WHERE role='user' AND active=TRUE
    `),

    pool.query(`
      SELECT COUNT(*) AS count
      FROM events WHERE active=TRUE
    `),

    pool.query(`
      SELECT
        p.id,
        p.full_name,
        p.phone,
        COALESCE(SUM(d.amount-d.paid_amount),0) AS total
      FROM people p
      JOIN debts d ON d.person_id=p.id
      WHERE p.role='user'
      GROUP BY p.id
      ORDER BY total DESC
      LIMIT 10
    `)
  ]);

  res.json({
    total: Number(sum.rows[0].total),
    debtCount: Number(sum.rows[0].debt_count),
    peopleCount: Number(people.rows[0].count),
    eventCount: Number(events.rows[0].count),
    topDebtors: top.rows
  });
});

// =====================================
// People search
// =====================================

app.get("/api/people/search", requireAdmin, async (req, res) => {

  const term = String(req.query.q || "").trim();

  if (term.length < 1) return res.json([]);

  const q = await pool.query(`
    SELECT id,full_name,phone
    FROM people
    WHERE role='user'
      AND active=TRUE
      AND (
        full_name ILIKE $1
        OR phone LIKE $2
      )
    ORDER BY full_name
    LIMIT 12
  `, [`%${term}%`, `%${digits(term)}%`]);

  res.json(q.rows);
});


// =====================================
// مدیریت افراد و مدیران
// =====================================
app.get("/api/admin/people", requireAdmin, async (req, res) => {
  const q = await pool.query(`
    SELECT p.id,p.full_name,p.phone,p.role,p.active,p.created_at,p.last_login_at,
      COALESCE(SUM(d.amount),0) AS total_amount,
      COALESCE(SUM(d.paid_amount),0) AS paid_amount,
      COALESCE(SUM(d.amount-d.paid_amount),0) AS remaining
    FROM people p
    LEFT JOIN debts d ON d.person_id=p.id
    WHERE p.role='user'
    GROUP BY p.id
    ORDER BY p.full_name
  `);
  res.json(q.rows);
});

app.post("/api/admin/people", requireAdmin, async (req,res) => {
  const name=String(req.body.name||"").trim();
  const phone=phoneNorm(req.body.phone);
  const initialPassword=String(req.body.password||"").trim();
  if(!name || phone.length<10 || initialPassword.length<8)
    return res.status(400).json({error:"نام، شماره موبایل معتبر و رمز اولیه حداقل ۸ کاراکتری الزامی است."});
  const exists=await pool.query("SELECT id FROM people WHERE phone=$1",[phone]);
  if(exists.rowCount) return res.status(409).json({error:"این شماره موبایل قبلاً ثبت شده است."});
  const hash=await bcrypt.hash(initialPassword,12);
  const q=await pool.query(`INSERT INTO people(full_name,phone,national_id_hash,role,must_change_password)
    VALUES($1,$2,$3,'user',TRUE) RETURNING id,full_name,phone,role`,[name,phone,hash]);
  res.json(q.rows[0]);
});

app.put("/api/admin/people/:id", requireAdmin, async (req,res) => {
  const name=String(req.body.name||"").trim();
  const phone=phoneNorm(req.body.phone);
  if(!name || phone.length<10) return res.status(400).json({error:"نام و شماره موبایل معتبر الزامی است."});
  const q=await pool.query(`UPDATE people SET full_name=$1,phone=$2
    WHERE id=$3 AND role='user' RETURNING id,full_name,phone`,[name,phone,req.params.id]);
  if(!q.rowCount) return res.status(404).json({error:"کاربر پیدا نشد یا قابل ویرایش نیست."});
  res.json(q.rows[0]);
});

app.delete("/api/admin/people/:id", requireAdmin, async (req,res) => {
  const q=await pool.query(`UPDATE people SET active=FALSE WHERE id=$1 AND role='user' RETURNING id`,[req.params.id]);
  if(!q.rowCount) return res.status(404).json({error:"کاربر پیدا نشد."});
  res.json({ok:true,message:"حساب غیرفعال شد؛ سوابق مالی حفظ شده‌اند."});
});

app.get("/api/admin/admins", requireAdmin, async (req,res) => {
  const q=await pool.query(`SELECT id,full_name,phone,active,created_at,last_login_at FROM people WHERE role='admin' ORDER BY created_at`);
  res.json(q.rows);
});

app.post("/api/admin/admins", requireAdmin, async (req,res) => {
  const name=String(req.body.name||"").trim();
  const phone=phoneNorm(req.body.phone);
  const password=String(req.body.password||"");
  if(!name || phone.length<10 || password.length<12)
    return res.status(400).json({error:"نام، شماره موبایل معتبر و رمز حداقل ۱۲ کاراکتری الزامی است."});
  const exists=await pool.query("SELECT id FROM people WHERE phone=$1",[phone]);
  if(exists.rowCount) return res.status(409).json({error:"این شماره موبایل قبلاً در سامانه ثبت شده است."});
  const hash=await bcrypt.hash(password,12);
  const q=await pool.query(`INSERT INTO people(full_name,phone,national_id_hash,role,must_change_password)
    VALUES($1,$2,$3,'admin',TRUE) RETURNING id,full_name,phone,role`,[name,phone,hash]);
  res.json(q.rows[0]);
});

app.patch("/api/admin/admins/:id/status", requireAdmin, async (req,res) => {
  const id=Number(req.params.id);
  if(id===Number(req.session.user.id)) return res.status(400).json({error:"امکان غیرفعال‌کردن حساب خودتان وجود ندارد."});
  const active=Boolean(req.body.active);
  const q=await pool.query(`UPDATE people SET active=$1 WHERE id=$2 AND role='admin' RETURNING id,active`,[active,id]);
  if(!q.rowCount) return res.status(404).json({error:"مدیر پیدا نشد."});
  res.json(q.rows[0]);
});

app.get("/api/admin/login-history", requireAdmin, async (req,res) => {
  const q=await pool.query(`SELECT h.id,p.id AS person_id,p.full_name,p.phone,p.role,
      h.logged_in_at AS login_at,p.active
    FROM login_history h JOIN people p ON p.id=h.person_id
    ORDER BY h.logged_in_at DESC LIMIT 500`);
  res.json(q.rows);
});


// =====================================
// Events
// =====================================

app.get("/api/events", requireAuth, async (req, res) => {

  const q = await pool.query(`
    SELECT id,title,event_date,default_amount,description
    FROM events
    WHERE active=TRUE
    ORDER BY event_date DESC
  `);

  res.json(q.rows);
});

app.post("/api/events", requireAdmin, async (req, res) => {

  const { title, date, amount, description } = req.body;

  if (!title || !date) {
    return res.status(400).json({
      error: "عنوان و تاریخ الزامی است."
    });
  }

  const q = await pool.query(`
    INSERT INTO events(
      title,event_date,default_amount,description
    )
    VALUES($1,$2,$3,$4)
    RETURNING *
  `, [
    String(title).trim(),
    date,
    money(amount),
    String(description || "")
  ]);

  res.json(q.rows[0]);
});

app.put("/api/events/:id", requireAdmin, async (req, res) => {

  const { title, date, amount, description } = req.body;

  const q = await pool.query(`
    UPDATE events
    SET title=$1,event_date=$2,default_amount=$3,description=$4
    WHERE id=$5
    RETURNING *
  `, [
    String(title).trim(),
    date,
    money(amount),
    String(description || ""),
    req.params.id
  ]);

  if (!q.rowCount) {
    return res.status(404).json({ error: "برنامه پیدا نشد." });
  }

  res.json(q.rows[0]);
});

app.delete("/api/events/:id", requireAdmin, async (req, res) => {

  const check = await pool.query(`
    SELECT e.id, COUNT(d.id) FILTER (WHERE d.amount>d.paid_amount) AS unsettled_count,
      COALESCE(SUM(d.amount-d.paid_amount),0) AS remaining
    FROM events e LEFT JOIN debts d ON d.event_id=e.id
    WHERE e.id=$1 GROUP BY e.id
  `,[req.params.id]);
  if(!check.rowCount) return res.status(404).json({error:"برنامه پیدا نشد."});
  if(Number(check.rows[0].unsettled_count)>0)
    return res.status(409).json({error:`امکان حذف برنامه وجود ندارد؛ هنوز ${check.rows[0].unsettled_count} بدهی تسویه‌نشده با مانده ${check.rows[0].remaining} تومان وجود دارد.`});
  await pool.query("UPDATE events SET active=FALSE WHERE id=$1",[req.params.id]);
  res.json({ok:true});
});

// =====================================
// Debt registration
// =====================================

app.post("/api/debts", requireAdmin, async (req, res) => {

  const personId = Number(req.body.personId);
  const eventId = Number(req.body.eventId);
  const amount = money(req.body.amount);

  if (!Number.isSafeInteger(personId) ||
      personId <= 0 ||
      !Number.isSafeInteger(eventId) ||
      eventId <= 0) {
    return res.status(400).json({
      error: "فرد و برنامه را انتخاب کنید."
    });
  }

  try {

    const q = await pool.query(`
      INSERT INTO debts(person_id,event_id,amount,note)
      SELECT p.id,e.id,$3,$4
      FROM people p
      CROSS JOIN events e
      WHERE p.id=$1 AND p.role='user'
        AND p.active=TRUE AND e.id=$2 AND e.active=TRUE
      ON CONFLICT(person_id,event_id)
      DO UPDATE SET
        amount=EXCLUDED.amount,
        note=EXCLUDED.note
      RETURNING *
    `, [
      personId,
      eventId,
      amount,
      String(req.body.note || "")
    ]);

    if (!q.rowCount) {
      return res.status(400).json({
        error: "فرد یا برنامه معتبر نیست."
      });
    }

    res.json(q.rows[0]);

  } catch (e) {
    console.error(e);
    res.status(400).json({
      error: "ثبت بدهی انجام نشد."
    });
  }
});

// =====================================
// Admin debts
// =====================================

app.get("/api/admin/debts", requireAdmin, async (req, res) => {

  const q = await pool.query(`
    SELECT
      d.id,
      p.full_name,
      p.phone,
      e.title,
      e.event_date,
      d.amount,
      d.paid_amount,
      d.amount-d.paid_amount AS remaining,
      d.note
    FROM debts d
    JOIN people p ON p.id=d.person_id
    JOIN events e ON e.id=d.event_id
    ORDER BY remaining DESC,p.full_name
  `);

  res.json(q.rows);
});

app.patch("/api/admin/debts/:id/payment", requireAdmin, async (req, res) => {

  const paid = Number(req.body.paidAmount);

  if (!Number.isSafeInteger(paid) || paid < 0) {
    return res.status(400).json({
      error: "مبلغ پرداختی نامعتبر است."
    });
  }

  const q = await pool.query(`
    UPDATE debts
    SET paid_amount=$1
    WHERE id=$2 AND $1<=amount
    RETURNING *
  `, [paid, req.params.id]);

  if (!q.rowCount) {
    return res.status(400).json({
      error: "مبلغ پرداختی نامعتبر است."
    });
  }

  res.json(q.rows[0]);
});


app.post("/api/admin/debts/:id/settle", requireAdmin, async (req,res) => {
  const q=await pool.query(`UPDATE debts SET paid_amount=amount WHERE id=$1 RETURNING id,amount,paid_amount,(amount-paid_amount) AS remaining`,[req.params.id]);
  if(!q.rowCount) return res.status(404).json({error:"بدهی پیدا نشد."});
  res.json(q.rows[0]);
});

app.delete("/api/admin/debts/:id", requireAdmin, async (req, res) => {

  await pool.query(
    "DELETE FROM debts WHERE id=$1",
    [req.params.id]
  );

  res.json({ ok: true });
});

// =====================================
// Excel import
// =====================================

app.post(
  "/api/admin/import-people",
  requireAdmin,
  upload.single("file"),
  async (req, res) => {

    if (!req.file) {
      return res.status(400).json({
        error: "فایل اکسل انتخاب نشده است."
      });
    }

    try {

      const wb = XLSX.read(req.file.buffer, {
        type: "buffer"
      });

      const rows = XLSX.utils.sheet_to_json(
        wb.Sheets[wb.SheetNames[0]],
        { defval: "" }
      );

      let inserted = 0;
      let updated = 0;
      let skipped = 0;

      for (const row of rows) {

        const vals = Object.entries(row).reduce(
          (a, [k, v]) => {
            a[String(k).trim().toLowerCase()] = v;
            return a;
          },
          {}
        );

        const name = String(
          vals.name ||
          vals.full_name ||
          vals["نام و نام خانوادگی"] ||
          vals["نام"] ||
          ""
        ).trim();

        const phone = phoneNorm(
          vals.phone ||
          vals.mobile ||
          vals["شماره موبایل"] ||
          vals["تلفن"] ||
          ""
        );

        const nid = nationalNorm(
          vals.national_id ||
          vals.nationalcode ||
          vals["کد ملی"] ||
          vals["کدملی"] ||
          ""
        );

        if (!name || phone.length < 10 || !nid) {
          skipped++;
          continue;
        }

        const hash = await bcrypt.hash(nid, 12);

        const exists = await pool.query(
          "SELECT id FROM people WHERE phone=$1",
          [phone]
        );

        if (exists.rowCount) {

          const result = await pool.query(`
            UPDATE people
            SET full_name=$1,
                national_id_hash=$2,
                active=TRUE
            WHERE phone=$3 AND role='user'
          `, [name, hash, phone]);

          if (result.rowCount) updated++;
          else skipped++;

        } else {

          await pool.query(`
            INSERT INTO people(
              full_name,phone,national_id_hash
            )
            VALUES($1,$2,$3)
          `, [name, phone, hash]);

          inserted++;
        }
      }

      res.json({
        inserted,
        updated,
        skipped,
        total: rows.length
      });

    } catch (e) {
      console.error(e);

      res.status(400).json({
        error: "خواندن فایل اکسل ناموفق بود. ستون‌های فایل را بررسی کنید."
      });
    }
  }
);

// =====================================
// Excel export
// =====================================

app.get("/api/admin/export-debts", requireAdmin, async (req, res) => {

  const q = await pool.query(`
    SELECT
      p.full_name AS "نام",
      p.phone AS "شماره موبایل",
      e.title AS "برنامه",
      e.event_date AS "تاریخ",
      d.amount AS "مبلغ بدهی",
      d.paid_amount AS "پرداخت شده",
      d.amount-d.paid_amount AS "مانده",
      d.note AS "توضیحات"
    FROM debts d
    JOIN people p ON p.id=d.person_id
    JOIN events e ON e.id=d.event_id
    ORDER BY p.full_name
  `);

  const ws = XLSX.utils.json_to_sheet(q.rows);
  const wb = XLSX.utils.book_new();

  XLSX.utils.book_append_sheet(
    wb,
    ws,
    "گزارش بدهی‌ها"
  );

  const buffer = XLSX.write(wb, {
    type: "buffer",
    bookType: "xlsx"
  });

  res.setHeader(
    "Content-Disposition",
    "attachment; filename=debts-report.xlsx"
  );

  res.type(
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
  ).send(buffer);
});

// =====================================
// Excel template
// =====================================

app.get("/api/admin/template", requireAdmin, (req, res) => {

  const wb = XLSX.utils.book_new();

  const ws = XLSX.utils.aoa_to_sheet([
    ["نام و نام خانوادگی", "شماره موبایل", "کد ملی"],
    ["علی رضایی", "09120000000", "0012345678"]
  ]);

  XLSX.utils.book_append_sheet(wb, ws, "افراد");

  const buffer = XLSX.write(wb, {
    type: "buffer",
    bookType: "xlsx"
  });

  res.setHeader(
    "Content-Disposition",
    "attachment; filename=people-template.xlsx"
  );

  res.type(
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
  ).send(buffer);
});

// =====================================
// Error handling
// =====================================

app.use((err, req, res, next) => {
  console.error(err);

  res.status(500).json({
    error: "خطای داخلی سرور."
  });
});

// =====================================
// Start server
// =====================================

initDb()
  .then(() => {

    const PORT = process.env.PORT || 3000;

    app.listen(PORT, () => {
      console.log("Bedehkaran server is running on port " + PORT);
    });

  })
  .catch(err => {
    console.error("Database initialization failed:", err);
    process.exit(1);
  });
