require("dotenv").config();
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
(async () => {
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
  try {
    const name = process.env.ADMIN_NAME || "مدیر سامانه";
    const phone = String(process.env.ADMIN_PHONE || "").replace(/\D/g, "");
    const password = process.env.ADMIN_PASSWORD || "";
    if (!phone || password.length < 12) throw new Error("ADMIN_PHONE and ADMIN_PASSWORD (12+ chars) are required.");
    await pool.query(`CREATE TABLE IF NOT EXISTS people (
      id BIGSERIAL PRIMARY KEY, full_name TEXT NOT NULL, phone TEXT UNIQUE NOT NULL,
      national_id_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
      must_change_password BOOLEAN NOT NULL DEFAULT TRUE, active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
    const hash = await bcrypt.hash(password, 12);
    await pool.query(`INSERT INTO people(full_name,phone,national_id_hash,role,must_change_password)
      VALUES($1,$2,$3,'admin',FALSE) ON CONFLICT(phone) DO UPDATE SET full_name=$1,national_id_hash=$3,role='admin',active=TRUE`,
      [name,phone,hash]);
    console.log("Admin account is ready:", phone);
  } finally { await pool.end(); }
})().catch(e => { console.error(e); process.exit(1); });
