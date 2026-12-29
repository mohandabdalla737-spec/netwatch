require("dotenv").config();
const express = require("express");
const path = require("path");
const helmet = require("helmet");
const net = require("net");
const crypto = require("crypto");
const morgan = require("morgan");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.set("trust proxy", 1);
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  console.error("Missing JWT_SECRET. Copy .env.example to .env and set a strong secret.");
  process.exit(1);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(morgan("dev"));
app.use(express.static(path.join(__dirname, "public")));

function signToken(user) {
  return jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: "12h" });
}
// الشركة والصلاحية تُقرأ من قاعدة البيانات في كل طلب، وليس من التوكن
async function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  let payload;
  try {
    if (!token) throw new Error("Missing token");
    payload = jwt.verify(token, JWT_SECRET);
  } catch {
    return res.status(401).json({ error: "Authentication required" });
  }
  try {
    const r = await pool.query("SELECT id,name,email,role,company_id FROM users WHERE id=$1", [payload.id]);
    if (!r.rows[0]) return res.status(401).json({ error: "Authentication required" });
    req.user = r.rows[0];
    next();
  } catch (e) {
    next(e);
  }
}
function adminOnly(req, res, next) {
  if (!["admin", "operator"].includes(req.user.role)) return res.status(403).json({ error: "Insufficient permissions" });
  next();
}
function asyncRoute(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}
function safeDevice(row) {
  const { snmp_community, ...rest } = row;
  return rest;
}

app.get("/api/health", asyncRoute(async (_req, res) => {
  await pool.query("SELECT 1");
  res.json({ ok: true, service: "NETWATCH AFRICA API", database: "connected" });
}));

// حد لمحاولات الدخول: 20 محاولة لكل عنوان في 15 دقيقة
const attempts = new Map();
function limitAuth(req, res, next) {
  const now = Date.now();
  let a = attempts.get(req.ip);
  if (!a || now > a.reset) attempts.set(req.ip, a = { n: 0, reset: now + 15 * 60 * 1000 });
  if (++a.n > 20) return res.status(429).json({ error: "Too many attempts. Try again later." });
  next();
}

app.post("/api/auth/register", limitAuth, asyncRoute(async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password || String(password).length < 10) {
    return res.status(400).json({ error: "Name, email and password (at least 10 characters) are required." });
  }
  const count = await pool.query("SELECT COUNT(*)::int AS n FROM users");
  // التسجيل المفتوح للمدير الأول فقط، حتى لا يرى أي غريب أجهزة الشبكة
  if (count.rows[0].n > 0) return res.status(403).json({ error: "Registration is closed." });
  const role = "admin";
  const hash = await bcrypt.hash(password, 12);
  try {
    const result = await pool.query(
      "INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,name,email,role",
      [name.trim(), email.trim().toLowerCase(), hash, role]
    );
    const user = result.rows[0];
    res.status(201).json({ token: signToken(user), user });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "This email is already registered." });
    throw e;
  }
}));

app.post("/api/auth/login", limitAuth, asyncRoute(async (req, res) => {
  const { email, password } = req.body || {};
  const result = await pool.query("SELECT * FROM users WHERE email=$1", [String(email || "").trim().toLowerCase()]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(String(password || ""), user.password_hash))) {
    return res.status(401).json({ error: "Invalid email or password." });
  }
  res.json({ token: signToken(user), user: { id: user.id, name: user.name, email: user.email, role: user.role } });
}));

app.get("/api/me", auth, (req, res) => res.json({ user: req.user }));

app.get("/api/dashboard", auth, asyncRoute(async (req, res) => {
  const company = [req.user.company_id];
  const [counts, recent, alerts, traffic] = await Promise.all([
    pool.query(`SELECT COUNT(*)::int total,
      COUNT(*) FILTER (WHERE status='online')::int online,
      COUNT(*) FILTER (WHERE status='offline')::int offline,
      (SELECT COUNT(*)::int FROM alerts a JOIN devices d ON d.id=a.device_id
        WHERE a.is_resolved=false AND d.company_id=$1) open_alerts
      FROM devices WHERE company_id=$1`, company),
    pool.query(`SELECT d.id,d.name,d.ip_address,d.type,d.vendor,d.location,d.status,d.last_seen,
      m.latency_ms,m.cpu_usage,m.memory_usage,m.download_bps,m.upload_bps
      FROM devices d LEFT JOIN LATERAL
      (SELECT * FROM metrics WHERE device_id=d.id ORDER BY sampled_at DESC LIMIT 1) m ON TRUE
      WHERE d.company_id=$1
      ORDER BY d.created_at DESC LIMIT 8`, company),
    pool.query(`SELECT a.*,d.name AS device_name FROM alerts a JOIN devices d ON d.id=a.device_id
      WHERE a.is_resolved=false AND d.company_id=$1 ORDER BY a.created_at DESC LIMIT 8`, company),
    pool.query(`SELECT date_trunc('minute',m.sampled_at) AS hour,
      COALESCE(AVG(m.download_bps),0)::bigint download_bps,
      COALESCE(AVG(m.upload_bps),0)::bigint upload_bps
      FROM metrics m JOIN devices d ON d.id=m.device_id
      WHERE d.company_id=$1 AND m.sampled_at > NOW()-INTERVAL '1 hour'
      AND (m.download_bps IS NOT NULL OR m.upload_bps IS NOT NULL)
      GROUP BY 1 ORDER BY 1`, company)
  ]);
  res.json({ counts: counts.rows[0], devices: recent.rows, alerts: alerts.rows, traffic: traffic.rows });
}));

app.get("/api/devices", auth, asyncRoute(async (req, res) => {
  const r = await pool.query("SELECT * FROM devices WHERE company_id=$1 ORDER BY created_at DESC", [req.user.company_id]);
  res.json(r.rows.map(safeDevice));
}));

app.post("/api/devices", auth, adminOnly, asyncRoute(async (req, res) => {
  const { name, ip_address, type, vendor, location, description, snmp_community } = req.body || {};
  if (!name || !ip_address) return res.status(400).json({ error: "Device name and IP address are required." });
  if (!net.isIP(String(ip_address).trim())) return res.status(400).json({ error: "Invalid IP address." });
  const r = await pool.query(
    `INSERT INTO devices(name,ip_address,type,vendor,location,description,snmp_community,company_id)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
    [name.trim(), ip_address.trim(), type || "Other", vendor || "", location || "", description || "",
      snmp_community || process.env.DEFAULT_SNMP_COMMUNITY || "public", req.user.company_id]
  );
  res.status(201).json(safeDevice(r.rows[0]));
}));

app.put("/api/devices/:id", auth, adminOnly, asyncRoute(async (req, res) => {
  const { name, ip_address, type, vendor, location, description, snmp_community } = req.body || {};
  if (ip_address != null && !net.isIP(String(ip_address))) return res.status(400).json({ error: "Invalid IP address." });
  const r = await pool.query(
    `UPDATE devices SET name=COALESCE($1,name),ip_address=COALESCE($2,ip_address),
     type=COALESCE($3,type),vendor=COALESCE($4,vendor),location=COALESCE($5,location),
     description=COALESCE($6,description),snmp_community=COALESCE($7,snmp_community)
     WHERE id=$8 AND company_id=$9 RETURNING *`,
    [name, ip_address, type, vendor, location, description, snmp_community, req.params.id, req.user.company_id]
  );
  if (!r.rows[0]) return res.status(404).json({ error: "Device not found" });
  res.json(safeDevice(r.rows[0]));
}));

app.delete("/api/devices/:id", auth, adminOnly, asyncRoute(async (req, res) => {
  const r = await pool.query("DELETE FROM devices WHERE id=$1 AND company_id=$2 RETURNING id",
    [req.params.id, req.user.company_id]);
  if (!r.rowCount) return res.status(404).json({ error: "Device not found" });
  res.json({ ok: true });
}));

app.get("/api/devices/:id/metrics", auth, asyncRoute(async (req, res) => {
  const r = await pool.query(
    `SELECT m.* FROM metrics m JOIN devices d ON d.id=m.device_id
     WHERE m.device_id=$1 AND d.company_id=$2 ORDER BY m.sampled_at DESC LIMIT 100`,
    [req.params.id, req.user.company_id]
  );
  res.json(r.rows);
}));

app.get("/api/alerts", auth, asyncRoute(async (req, res) => {
  const r = await pool.query(`SELECT a.*,d.name AS device_name FROM alerts a
    JOIN devices d ON d.id=a.device_id WHERE d.company_id=$1
    ORDER BY a.created_at DESC LIMIT 100`, [req.user.company_id]);
  res.json(r.rows);
}));
app.patch("/api/alerts/:id/resolve", auth, adminOnly, asyncRoute(async (req, res) => {
  const r = await pool.query(
    `UPDATE alerts SET is_resolved=true,resolved_at=NOW()
     WHERE id=$1 AND device_id IN (SELECT id FROM devices WHERE company_id=$2) RETURNING *`,
    [req.params.id, req.user.company_id]
  );
  if (!r.rows[0]) return res.status(404).json({ error: "Alert not found" });
  res.json(r.rows[0]);
}));

// ينشئ تنبيهاً فقط إذا لم يكن هناك تنبيه مفتوح بنفس العنوان
function openAlert(deviceId, severity, title, message) {
  return pool.query(
    `INSERT INTO alerts(device_id,severity,title,message) SELECT $1::bigint,$2::varchar,$3::varchar,$4::text
     WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE device_id=$1::bigint AND title=$3::varchar AND is_resolved=false)`,
    [deviceId, severity, title, message]
  );
}
function closeAlert(deviceId, title) {
  return pool.query(
    "UPDATE alerts SET is_resolved=true,resolved_at=NOW() WHERE device_id=$1 AND title=$2 AND is_resolved=false",
    [deviceId, title]
  );
}

// ===== واجهة الـ Agent =====
// لكل شركة مفتاح خاص (نحفظ بصمته فقط). مفتاح AGENT_KEY القديم يبقى للشركة رقم 1
const agentAuth = asyncRoute(async (req, res, next) => {
  const key = String(req.headers["x-agent-key"] || "");
  if (key) {
    const expected = Buffer.from(process.env.AGENT_KEY || "");
    const given = Buffer.from(key);
    if (expected.length && given.length === expected.length && crypto.timingSafeEqual(given, expected)) {
      req.companyId = 1;
      return next();
    }
    const hash = crypto.createHash("sha256").update(key).digest("hex");
    const r = await pool.query("SELECT id FROM companies WHERE agent_key_hash=$1", [hash]);
    if (r.rows[0]) {
      req.companyId = r.rows[0].id;
      return next();
    }
  }
  res.status(401).json({ error: "Invalid agent key" });
});

// يقبل الأرقام الموجبة فقط، وغير ذلك يُحفظ فارغاً
const num = v => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);

async function saveResult(device, result) {
  if (!result.online) {
    await pool.query("UPDATE devices SET status='offline' WHERE id=$1", [device.id]);
    await openAlert(device.id, "critical", "Device unreachable",
      `${device.name} (${device.ip_address}) did not respond to Ping or SNMP.`);
    return;
  }
  const latency = num(result.latency_ms);
  const cpu = num(result.cpu_usage);
  const memory = num(result.memory_usage);
  await pool.query("UPDATE devices SET status='online',last_seen=NOW() WHERE id=$1", [device.id]);
  await pool.query(
    `INSERT INTO metrics(device_id,latency_ms,uptime_ticks,download_bps,upload_bps,cpu_usage,memory_usage)
     VALUES($1,$2,$3,$4,$5,$6,$7)`,
    [device.id, latency, num(result.uptime_ticks), num(result.download_bps), num(result.upload_bps), cpu, memory]
  );
  await closeAlert(device.id, "Device unreachable");
  if (latency > 1000) await openAlert(device.id, "warning", "High response time", `${device.name} responded in ${latency} ms.`);
  else await closeAlert(device.id, "High response time");

  // تنبيه عند تجاوز المعالج أو الذاكرة للحد (90% إلا إذا حُدد ALERT_THRESHOLD)
  const limit = Number(process.env.ALERT_THRESHOLD || 90);
  for (const [title, value, label] of [
    ["High CPU usage", cpu, "CPU"],
    ["High memory usage", memory, "RAM"]
  ]) {
    if (value == null) continue; // لا توجد قراءة: نترك التنبيه كما هو
    if (value > limit) await openAlert(device.id, "warning", title, `${device.name}: ${label} is at ${value}%.`);
    else await closeAlert(device.id, title);
  }
}

app.get("/api/agent/devices", agentAuth, asyncRoute(async (req, res) => {
  const r = await pool.query("SELECT id,name,ip_address,snmp_community FROM devices WHERE company_id=$1", [req.companyId]);
  res.json(r.rows);
}));

app.post("/api/agent/results", agentAuth, asyncRoute(async (req, res) => {
  const { results } = req.body || {};
  if (!Array.isArray(results)) return res.status(400).json({ error: "results must be an array" });
  const r = await pool.query("SELECT id,name,ip_address FROM devices WHERE company_id=$1", [req.companyId]);
  const devices = new Map(r.rows.map(d => [String(d.id), d]));
  let saved = 0;
  for (const result of results) {
    const device = devices.get(String(result?.device_id));
    if (!device) continue; // جهاز حُذف أو يتبع شركة أخرى
    await saveResult(device, result);
    saved++;
  }
  res.json({ ok: true, saved });
}));

// زر "Poll devices now": الفحص صار من مهمة الـ Agent
app.post("/api/monitoring/poll-now", auth, adminOnly, (_req, res) => {
  res.json({ ok: true, message: "The agent checks devices automatically." });
});

app.post("/api/ai/chat", auth, asyncRoute(async (req, res) => {
  const { message, language = "ar" } = req.body || {};
  if (!message || !String(message).trim()) return res.status(400).json({ error: "Message is required." });
  const context = await pool.query(`
    SELECT
      (SELECT COUNT(*)::int FROM devices WHERE company_id=$1) AS total_devices,
      (SELECT COUNT(*)::int FROM devices WHERE company_id=$1 AND status='online') AS online_devices,
      (SELECT COUNT(*)::int FROM devices WHERE company_id=$1 AND status='offline') AS offline_devices,
      (SELECT COUNT(*)::int FROM alerts a JOIN devices d ON d.id=a.device_id
        WHERE d.company_id=$1 AND a.is_resolved=false) AS open_alerts`, [req.user.company_id]);
  const stats = context.rows[0];

  if (process.env.AI_API_URL && process.env.AI_API_KEY && process.env.AI_MODEL) {
    const response = await fetch(process.env.AI_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${process.env.AI_API_KEY}` },
      body: JSON.stringify({
        model: process.env.AI_MODEL,
        messages: [
          { role: "system", content: `You are NETWATCH AFRICA's network operations assistant. Reply in ${language === "en" ? "English" : "Arabic"}. Be clear and cautious. Never claim you executed a network change. Current database summary: ${JSON.stringify(stats)}. The summary does not include CPU/RAM readings.` },
          { role: "user", content: String(message).slice(0, 4000) }
        ],
        temperature: 0.2
      })
    });
    const data = await response.json();
    if (!response.ok) return res.status(502).json({ error: "AI provider request failed", details: data.error?.message || "Provider error" });
    return res.json({ reply: data.choices?.[0]?.message?.content || "No response from AI provider.", stats });
  }

  const reply = language === "en"
    ? `NETWATCH AFRICA status: ${stats.online_devices} online, ${stats.offline_devices} offline, ${stats.open_alerts} unresolved alerts, from ${stats.total_devices} registered devices. AI provider is not configured yet.`
    : `ملخص NETWATCH AFRICA: يوجد ${stats.online_devices} جهاز متصل، و${stats.offline_devices} جهاز غير متصل، و${stats.open_alerts} تنبيه غير محلول، من أصل ${stats.total_devices} أجهزة مسجلة. خدمة الذكاء الاصطناعي الخارجية لم تُضبط بعد؛ هذه إجابة أولية من بيانات المنصة.`;
  res.json({ reply, stats, demo: true });
}));

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Server error", details: process.env.NODE_ENV === "production" ? undefined : err.message });
});

async function start() {
  await pool.query("SELECT 1");
  app.listen(PORT, () => console.log(`NETWATCH AFRICA running at http://localhost:${PORT}`));
}
start().catch(err => {
  console.error("Could not start. Check PostgreSQL and DATABASE_URL.", err);
  process.exit(1);
});
