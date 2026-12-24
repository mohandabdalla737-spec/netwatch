require("dotenv").config();
const express = require("express");
const path = require("path");
const helmet = require("helmet");
const net = require("net");
const { execFile } = require("child_process");
const morgan = require("morgan");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const snmp = require("net-snmp");

const app = express();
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
function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  try {
    if (!token) throw new Error("Missing token");
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Authentication required" });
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

app.get("/api/dashboard", auth, asyncRoute(async (_req, res) => {
  const [counts, recent, alerts, traffic] = await Promise.all([
    pool.query(`SELECT COUNT(*)::int total,
      COUNT(*) FILTER (WHERE status='online')::int online,
      COUNT(*) FILTER (WHERE status='offline')::int offline,
      (SELECT COUNT(*)::int FROM alerts WHERE is_resolved=false) open_alerts FROM devices`),
    pool.query(`SELECT d.id,d.name,d.ip_address,d.type,d.vendor,d.location,d.status,d.last_seen,
      m.latency_ms,m.cpu_usage,m.memory_usage,m.download_bps,m.upload_bps
      FROM devices d LEFT JOIN LATERAL
      (SELECT * FROM metrics WHERE device_id=d.id ORDER BY sampled_at DESC LIMIT 1) m ON TRUE
      ORDER BY d.created_at DESC LIMIT 8`),
    pool.query(`SELECT a.*,d.name AS device_name FROM alerts a LEFT JOIN devices d ON d.id=a.device_id
      WHERE a.is_resolved=false ORDER BY a.created_at DESC LIMIT 8`),
    pool.query(`SELECT date_trunc('minute',sampled_at) AS hour,
      COALESCE(AVG(download_bps),0)::bigint download_bps,
      COALESCE(AVG(upload_bps),0)::bigint upload_bps
      FROM metrics WHERE sampled_at > NOW()-INTERVAL '1 hour'
      AND (download_bps IS NOT NULL OR upload_bps IS NOT NULL)
      GROUP BY 1 ORDER BY 1`)
  ]);
  res.json({ counts: counts.rows[0], devices: recent.rows, alerts: alerts.rows, traffic: traffic.rows });
}));

app.get("/api/devices", auth, asyncRoute(async (_req, res) => {
  const r = await pool.query("SELECT * FROM devices ORDER BY created_at DESC");
  res.json(r.rows.map(safeDevice));
}));

app.post("/api/devices", auth, adminOnly, asyncRoute(async (req, res) => {
  const { name, ip_address, type, vendor, location, description, snmp_community } = req.body || {};
  if (!name || !ip_address) return res.status(400).json({ error: "Device name and IP address are required." });
  if (!net.isIP(String(ip_address).trim())) return res.status(400).json({ error: "Invalid IP address." });
  const r = await pool.query(
    `INSERT INTO devices(name,ip_address,type,vendor,location,description,snmp_community)
     VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
    [name.trim(), ip_address.trim(), type || "Other", vendor || "", location || "", description || "",
      snmp_community || process.env.DEFAULT_SNMP_COMMUNITY || "public"]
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
     WHERE id=$8 RETURNING *`,
    [name, ip_address, type, vendor, location, description, snmp_community, req.params.id]
  );
  if (!r.rows[0]) return res.status(404).json({ error: "Device not found" });
  res.json(safeDevice(r.rows[0]));
}));

app.delete("/api/devices/:id", auth, adminOnly, asyncRoute(async (req, res) => {
  const r = await pool.query("DELETE FROM devices WHERE id=$1 RETURNING id", [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: "Device not found" });
  res.json({ ok: true });
}));

app.get("/api/devices/:id/metrics", auth, asyncRoute(async (req, res) => {
  const r = await pool.query("SELECT * FROM metrics WHERE device_id=$1 ORDER BY sampled_at DESC LIMIT 100", [req.params.id]);
  res.json(r.rows);
}));

app.get("/api/alerts", auth, asyncRoute(async (_req, res) => {
  const r = await pool.query(`SELECT a.*,d.name AS device_name FROM alerts a
    LEFT JOIN devices d ON d.id=a.device_id ORDER BY a.created_at DESC LIMIT 100`);
  res.json(r.rows);
}));
app.patch("/api/alerts/:id/resolve", auth, adminOnly, asyncRoute(async (req, res) => {
  const r = await pool.query("UPDATE alerts SET is_resolved=true,resolved_at=NOW() WHERE id=$1 RETURNING *", [req.params.id]);
  if (!r.rows[0]) return res.status(404).json({ error: "Alert not found" });
  res.json(r.rows[0]);
}));

function snmpGet(ip, community) {
  return new Promise((resolve, reject) => {
    const session = snmp.createSession(ip, community, {
      version: snmp.Version2c,
      timeout: Number(process.env.SNMP_TIMEOUT_MS || 3000),
      retries: Number(process.env.SNMP_RETRIES || 1)
    });
    const started = Date.now();
    session.get(["1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"], (error, varbinds) => {
      session.close();
      if (error) return reject(error);
      for (const vb of varbinds) if (snmp.isVarbindError(vb)) return reject(new Error(snmp.varbindError(vb)));
      resolve({ latency_ms: Date.now() - started, uptime_ticks: Number(varbinds[0].value), sys_name: String(varbinds[1].value) });
    });
  });
}

// يقرأ عمود واحد من جدول SNMP ويرجع { رقم المنفذ: القيمة }
function snmpColumn(session, oid, convert = Number) {
  return new Promise((resolve, reject) => {
    const values = {};
    session.subtree(oid, 20, varbinds => {
      for (const vb of varbinds) {
        if (snmp.isVarbindError(vb)) continue;
        // عدادات 64-bit تصل على شكل Buffer
        values[vb.oid.slice(oid.length + 1)] = Buffer.isBuffer(vb.value)
          ? Number(BigInt("0x" + (vb.value.toString("hex") || "0")))
          : convert(vb.value);
      }
    }, error => (error ? reject(error) : resolve(values)));
  });
}

// عدادات البايتات لكل منفذ شغال (بدون loopback)
async function snmpCounters(ip, community) {
  const session = snmp.createSession(ip, community, {
    version: snmp.Version2c,
    timeout: Number(process.env.SNMP_TIMEOUT_MS || 3000),
    retries: Number(process.env.SNMP_RETRIES || 1)
  });
  try {
    const col = oid => snmpColumn(session, oid);
    const type = await col("1.3.6.1.2.1.2.2.1.3");
    const status = await col("1.3.6.1.2.1.2.2.1.8");
    let rx = await col("1.3.6.1.2.1.31.1.1.1.6").catch(() => ({}));
    let tx = await col("1.3.6.1.2.1.31.1.1.1.10").catch(() => ({}));
    let bits = 64;
    if (!Object.keys(rx).length || !Object.keys(tx).length) {
      rx = await col("1.3.6.1.2.1.2.2.1.10");
      tx = await col("1.3.6.1.2.1.2.2.1.16");
      bits = 32;
    }
    const ports = {};
    for (const i of Object.keys(rx)) {
      if (status[i] === 1 && type[i] !== 24 && tx[i] !== undefined) ports[i] = { rx: rx[i], tx: tx[i] };
    }
    return { at: Date.now(), bits, ports };
  } finally {
    session.close();
  }
}

// السرعة = فرق العداد × 8 ÷ الثواني. نأخذ المنفذ الأكثر حركة لتفادي تكرار منافذ ويندوز الوهمية
const lastCounters = new Map();
function trafficRate(deviceId, current) {
  const previous = lastCounters.get(deviceId);
  lastCounters.set(deviceId, current);
  const empty = { download_bps: null, upload_bps: null };
  if (!previous || previous.bits !== current.bits) return empty;
  const seconds = (current.at - previous.at) / 1000;
  if (seconds < 1) return empty;
  const diff = (now, before) => {
    if (now >= before) return now - before;
    return current.bits === 32 ? now + 2 ** 32 - before : null;
  };
  let best = null;
  for (const [i, port] of Object.entries(current.ports)) {
    const old = previous.ports[i];
    if (!old) continue;
    const rx = diff(port.rx, old.rx);
    const tx = diff(port.tx, old.tx);
    if (rx === null || tx === null) continue;
    if (!best || rx + tx > best.rx + best.tx) best = { rx, tx };
  }
  if (!best) return empty;
  return {
    download_bps: Math.round(best.rx * 8 / seconds),
    upload_bps: Math.round(best.tx * 8 / seconds)
  };
}

// نسبة استخدام المعالج والذاكرة (HOST-RESOURCES-MIB)، وتبقى فارغة إذا لم يدعمها الجهاز
async function snmpUsage(ip, community) {
  const session = snmp.createSession(ip, community, {
    version: snmp.Version2c,
    timeout: Number(process.env.SNMP_TIMEOUT_MS || 3000),
    retries: Number(process.env.SNMP_RETRIES || 1)
  });
  const percent = n => Math.round(n * 10) / 10;
  try {
    const col = (oid, convert) => snmpColumn(session, oid, convert).catch(() => ({}));
    const loads = Object.values(await col("1.3.6.1.2.1.25.3.3.1.2"));
    const type = await col("1.3.6.1.2.1.25.2.3.1.2", String);
    const size = await col("1.3.6.1.2.1.25.2.3.1.5");
    const used = await col("1.3.6.1.2.1.25.2.3.1.6");
    const ram = Object.keys(type).find(i => type[i] === "1.3.6.1.2.1.25.2.1.2");
    return {
      cpu_usage: loads.length ? percent(loads.reduce((a, b) => a + b, 0) / loads.length) : null,
      memory_usage: ram && size[ram] > 0 && used[ram] >= 0 ? percent(used[ram] * 100 / size[ram]) : null
    };
  } finally {
    session.close();
  }
}

function ping(ip) {
  const timeout = Number(process.env.SNMP_TIMEOUT_MS || 3000);
  const win = process.platform === "win32";
  const args = win
    ? ["-n", "1", "-w", String(timeout), ip]
    : ["-c", "1", "-W", String(Math.ceil(timeout / 1000)), ip];
  return new Promise(resolve => {
    execFile("ping", args, { timeout: timeout + 2000 }, (error, stdout) => {
      const time = String(stdout).match(/[=<]\s*([\d.]+)\s*ms/i);
      // في ويندوز قد ينجح الأمر رغم أن الرد "Destination host unreachable"
      const ok = !error && (!win || /TTL=/i.test(stdout) || Boolean(time));
      resolve({ ok, latency_ms: ok && time ? Number(time[1]) : null });
    });
  });
}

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

// الجهاز متصل إذا رد على Ping أو SNMP
async function pollDevice(device) {
  const [pong, sample] = await Promise.all([
    ping(device.ip_address),
    snmpGet(device.ip_address, device.snmp_community).catch(() => null)
  ]);
  if (!pong.ok && !sample) {
    await pool.query("UPDATE devices SET status='offline' WHERE id=$1", [device.id]);
    await openAlert(device.id, "critical", "Device unreachable",
      `${device.name} (${device.ip_address}) did not respond to Ping or SNMP.`);
    return;
  }
  const latency = pong.latency_ms ?? sample?.latency_ms ?? null;
  const uptime = sample && Number.isFinite(sample.uptime_ticks) ? sample.uptime_ticks : null;
  await pool.query("UPDATE devices SET status='online',last_seen=NOW() WHERE id=$1", [device.id]);
  const counters = sample
    ? await snmpCounters(device.ip_address, device.snmp_community).catch(e => {
        console.error(`Traffic read failed for ${device.name}:`, e.message);
        return null;
      })
    : null;
  const traffic = counters ? trafficRate(device.id, counters) : { download_bps: null, upload_bps: null };
  const usage = sample
    ? await snmpUsage(device.ip_address, device.snmp_community).catch(() => null)
    : null;
  await pool.query(
    `INSERT INTO metrics(device_id,latency_ms,uptime_ticks,download_bps,upload_bps,cpu_usage,memory_usage)
     VALUES($1,$2,$3,$4,$5,$6,$7)`,
    [device.id, latency, uptime, traffic.download_bps, traffic.upload_bps,
      usage?.cpu_usage ?? null, usage?.memory_usage ?? null]
  );
  await closeAlert(device.id, "Device unreachable");
  if (latency > 1000) await openAlert(device.id, "warning", "High response time", `${device.name} responded in ${latency} ms.`);
  else await closeAlert(device.id, "High response time");

  // تنبيه عند تجاوز المعالج أو الذاكرة للحد (90% إلا إذا حُدد ALERT_THRESHOLD)
  const limit = Number(process.env.ALERT_THRESHOLD || 90);
  for (const [title, value, label] of [
    ["High CPU usage", usage?.cpu_usage, "CPU"],
    ["High memory usage", usage?.memory_usage, "RAM"]
  ]) {
    if (value == null) continue; // لا توجد قراءة: نترك التنبيه كما هو
    if (value > limit) await openAlert(device.id, "warning", title, `${device.name}: ${label} is at ${value}%.`);
    else await closeAlert(device.id, title);
  }
}

let pollBusy = false;
async function pollAll() {
  if (pollBusy) return;
  pollBusy = true;
  try {
    const r = await pool.query("SELECT * FROM devices");
    await Promise.all(r.rows.map(pollDevice));
  } catch (e) {
    console.error("Polling error:", e.message);
  } finally {
    pollBusy = false;
  }
}

app.post("/api/monitoring/poll-now", auth, adminOnly, asyncRoute(async (_req, res) => {
  await pollAll();
  res.json({ ok: true, message: "Monitoring cycle completed." });
}));

app.post("/api/ai/chat", auth, asyncRoute(async (req, res) => {
  const { message, language = "ar" } = req.body || {};
  if (!message || !String(message).trim()) return res.status(400).json({ error: "Message is required." });
  const context = await pool.query(`
    SELECT
      (SELECT COUNT(*)::int FROM devices) AS total_devices,
      (SELECT COUNT(*)::int FROM devices WHERE status='online') AS online_devices,
      (SELECT COUNT(*)::int FROM devices WHERE status='offline') AS offline_devices,
      (SELECT COUNT(*)::int FROM alerts WHERE is_resolved=false) AS open_alerts`);
  const stats = context.rows[0];

  if (process.env.AI_API_URL && process.env.AI_API_KEY && process.env.AI_MODEL) {
    const response = await fetch(process.env.AI_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Authorization": `Bearer ${process.env.AI_API_KEY}` },
      body: JSON.stringify({
        model: process.env.AI_MODEL,
        messages: [
          { role: "system", content: `You are NETWATCH AFRICA's network operations assistant. Reply in ${language === "en" ? "English" : "Arabic"}. Be clear and cautious. Never claim you executed a network change. Current database summary: ${JSON.stringify(stats)}. Explain that CPU/RAM metrics require vendor-specific SNMP OIDs and are not yet collected by this starter.` },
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
  const interval = Math.max(30, Number(process.env.SNMP_POLL_INTERVAL_SECONDS || 60)) * 1000;
  setInterval(pollAll, interval);
  setTimeout(pollAll, 5000);
}
start().catch(err => {
  console.error("Could not start. Check PostgreSQL and DATABASE_URL.", err);
  process.exit(1);
});