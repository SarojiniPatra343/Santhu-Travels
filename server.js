require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const { promisify } = require("util");
const mysql = require("mysql2/promise");
const { rateLimit } = require("express-rate-limit");

const { PORT = 5000, DB_HOST = "127.0.0.1", DB_PORT = 3306, DB_USER = "root", DB_PASSWORD = "", DB_NAME = "santhu_travels", ADMIN_KEY } = process.env;
if (!ADMIN_KEY || ADMIN_KEY.startsWith("change-this")) {
  console.error("Set your own ADMIN_KEY in the .env file");
  process.exit(1);
}

const SERVICES = ["Cab booking", "Bus rental", "Driver service"];
const STATUSES = ["New", "Confirmed", "Completed", "Cancelled"];
const db = mysql.createPool({ host: DB_HOST, port: Number(DB_PORT), user: DB_USER, password: DB_PASSWORD, database: DB_NAME, dateStrings: true,
  ssl: process.env.DB_SSL === "true" ? { minVersion: "TLSv1.2", rejectUnauthorized: true } : undefined, enableKeepAlive: true });
const isText = v => typeof v === "string" && v.trim().length > 0 && v.trim().length <= 100;
const invalid = res => res.status(400).json({ error: "Please check the details." });

const app = express();
app.set("trust proxy", Number(process.env.TRUST_PROXY || 0));
app.use(express.json({ limit: "10kb" }));
app.use(express.static("public"));

const limit = max => rateLimit({ windowMs: 15 * 60 * 1000, max, message: { error: "Too many requests. Try later." } });
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "admin@santhu.com").toLowerCase();
let adminToken = null;
const admin = (req, res, next) =>
  adminToken && /(?:^|; )admin=([a-f0-9]{64})/.exec(req.headers.cookie || "")?.[1] === adminToken
    ? next() : res.status(401).json({ error: "Please login as admin" });

app.post("/api/bookings", limit(10), async (req, res) => {
  const { Service, Name, Mobile, Pickup, Drop, Date: day, Passengers } = req.body || {};
  const people = Number(Passengers || 1);
  if (!SERVICES.includes(Service) || ![Name, Pickup, Drop].every(isText) ||
      !/^[0-9+ ]{10,15}$/.test(Mobile) || !/^\d{4}-\d{2}-\d{2}$/.test(day) ||
      isNaN(Date.parse(day)) || !Number.isInteger(people) || people < 1 || people > 100) return invalid(res);
  await db.execute(
    "INSERT INTO bookings (service, name, mobile, pickup, drop_place, travel_date, passengers) VALUES (?, ?, ?, ?, ?, ?, ?)",
    [Service, Name.trim(), Mobile, Pickup.trim(), Drop.trim(), day, people]);
  res.status(201).json({ ok: true });
});

const scrypt = promisify(crypto.scrypt);
const sha = v => crypto.createHash("sha256").update(v).digest("hex");
const cookie = { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", maxAge: 7 * 24 * 60 * 60 * 1000 };
const tokenOf = req => /(?:^|; )session=([a-f0-9]{64})/.exec(req.headers.cookie || "")?.[1];
async function signIn(res, id, name) {
  const token = crypto.randomBytes(32).toString("hex");
  await db.execute("UPDATE users SET token = ? WHERE id = ?", [sha(token), id]);
  res.cookie("session", token, cookie).json({ name });
}

app.post("/api/register", limit(20), async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!isText(name) || !isText(email) || !/^\S+@\S+\.\S+$/.test(email) ||
      typeof password !== "string" || password.length < 8 || password.length > 100) return invalid(res);
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = (await scrypt(password, salt, 64)).toString("hex");
  try {
    const [r] = await db.execute("INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
      [name.trim(), email.trim().toLowerCase(), salt + ":" + hash]);
    await signIn(res, r.insertId, name.trim());
  } catch (err) {
    if (err.code !== "ER_DUP_ENTRY") throw err;
    res.status(409).json({ error: "This email is already registered." });
  }
});
app.post("/api/login", limit(20), async (req, res) => {
  const { email, password } = req.body || {};
  if (!isText(email) || typeof password !== "string" || password.length > 100) return invalid(res);
  if (email.trim().toLowerCase() === ADMIN_EMAIL && password === ADMIN_KEY) {
    adminToken = crypto.randomBytes(32).toString("hex");
    return res.cookie("admin", adminToken, cookie).json({ admin: true });
  }
  const [[user]] = await db.execute("SELECT * FROM users WHERE email = ?", [email.trim().toLowerCase()]);
  if (user) {
    const [salt, hash] = user.password.split(":");
    if (crypto.timingSafeEqual(await scrypt(password, salt, 64), Buffer.from(hash, "hex"))) return signIn(res, user.id, user.name);
  }
  res.status(401).json({ error: "Wrong email or password." });
});
app.get("/api/me", async (req, res) => {
  const token = tokenOf(req);
  const [rows] = token ? await db.execute("SELECT name FROM users WHERE token = ?", [sha(token)]) : [[]];
  res.json({ name: rows[0]?.name || null });
});
app.post("/api/logout", async (req, res) => {
  const token = tokenOf(req);
  if (token) await db.execute("UPDATE users SET token = NULL WHERE token = ?", [sha(token)]);
  if (/(?:^|; )admin=/.test(req.headers.cookie || "")) adminToken = null;
  res.clearCookie("admin").clearCookie("session").json({ ok: true });
});

app.get("/api/drivers", async (req, res) => {
  const [rows] = await db.query("SELECT name, experience, vehicle FROM santhu_drivers WHERE available = 1 AND left_on IS NULL ORDER BY name");
  res.json(rows);
});

app.use("/api/admin", limit(200), admin);
app.get("/api/admin/bookings", async (req, res) => {
  const [rows] = await db.query(
    `SELECT id AS _id, service AS Service, name AS Name, mobile AS Mobile, pickup AS Pickup, drop_place AS \`Drop\`,
     travel_date AS \`Date\`, passengers AS Passengers, driver, status FROM bookings ORDER BY id DESC LIMIT 200`);
  res.json(rows);
});
app.patch("/api/admin/bookings/:id", async (req, res) => {
  const { status, driver = "" } = req.body || {};
  if (!STATUSES.includes(status) || typeof driver !== "string" || driver.length > 100) return invalid(res);
  const [result] = await db.execute("UPDATE bookings SET status = ?, driver = ? WHERE id = ?", [status, driver.trim(), req.params.id]);
  if (!result.affectedRows) return res.status(404).json({ error: "Booking not found" });
  res.json({ ok: true });
});

const isDate = v => /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(Date.parse(v));
app.get("/api/admin/drivers", async (req, res) => {
  const [rows] = await db.query("SELECT * FROM santhu_drivers ORDER BY name");
  res.json(rows);
});
app.post("/api/admin/drivers", async (req, res) => {
  const { name, mobile, licence, address, experience, vehicle, joined } = req.body || {};
  const years = Number(experience);
  if (![name, licence, address, vehicle].every(isText) || !/^[0-9+ ]{10,15}$/.test(mobile) ||
      !Number.isInteger(years) || years < 0 || years > 60 || !isDate(joined)) return invalid(res);
  try {
    await db.execute("INSERT INTO santhu_drivers (name, mobile, licence, address, experience, vehicle, joined_on) VALUES (?, ?, ?, ?, ?, ?, ?)",
      [name.trim(), mobile, licence.trim().toUpperCase(), address.trim(), years, vehicle.trim(), joined]);
    res.status(201).json({ ok: true });
  } catch (err) {
    if (err.code !== "ER_DUP_ENTRY") throw err;
    res.status(409).json({ error: "This licence number is already added." });
  }
});
app.patch("/api/admin/drivers/:id", async (req, res) => {
  await db.execute("UPDATE santhu_drivers SET available = ? WHERE id = ?", [req.body?.available ? 1 : 0, req.params.id]);
  res.json({ ok: true });
});
app.patch("/api/admin/drivers/:id/offboard", async (req, res) => {
  const { left, reason } = req.body || {};
  if (!isDate(left) || !isText(reason)) return invalid(res);
  const [r] = await db.execute("UPDATE santhu_drivers SET left_on = ?, leaving_reason = ?, available = 0 WHERE id = ? AND left_on IS NULL AND joined_on <= ?",
    [left, reason.trim(), req.params.id, left]);
  if (!r.affectedRows) return res.status(400).json({ error: "Leaving date cannot be before the joining date." });
  res.json({ ok: true });
});

app.use((err, req, res, next) => {
  if (err.status === 400) return invalid(res);
  console.error(err);
  res.status(500).json({ error: "Server error." });
});

db.query(`CREATE TABLE IF NOT EXISTS santhu_drivers (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  mobile VARCHAR(15) NOT NULL,
  licence VARCHAR(100) NOT NULL UNIQUE,
  address VARCHAR(100) NOT NULL,
  experience INT NOT NULL,
  vehicle VARCHAR(100) NOT NULL,
  joined_on DATE NOT NULL,
  available TINYINT NOT NULL DEFAULT 1,
  left_on DATE NULL,
  leaving_reason VARCHAR(100) NULL
)`)
  .then(() => db.query("SELECT 1 FROM bookings LIMIT 1"))
  .then(() => db.query(`CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(100) NOT NULL UNIQUE,
  password VARCHAR(200) NOT NULL,
  token CHAR(64)
)`))
  .then(() => app.listen(PORT, () => console.log(`Open http://localhost:${PORT}`)))
  .catch(err => { console.error("MySQL error:", err.message); process.exit(1); });