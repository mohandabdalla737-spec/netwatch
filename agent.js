// NETWATCH Agent: يعمل داخل شبكة العميل، يفحص الأجهزة ويرسل النتائج للسيرفر
require("dotenv").config();
const { execFile } = require("child_process");
const snmp = require("net-snmp");

const SERVER_URL = (process.env.SERVER_URL || "http://localhost:3000").replace(/\/+$/, "");
const AGENT_KEY = process.env.AGENT_KEY;

if (!AGENT_KEY) {
  console.error("Missing AGENT_KEY in .env");
  process.exit(1);
}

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

async function checkDevice(device) {
  const [pong, sample] = await Promise.all([
    ping(device.ip_address),
    snmpGet(device.ip_address, device.snmp_community).catch(() => null)
  ]);
  if (!pong.ok && !sample) return { device_id: device.id, online: false };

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

  return {
    device_id: device.id,
    online: true,
    latency_ms: pong.latency_ms ?? sample?.latency_ms ?? null,
    uptime_ticks: sample && Number.isFinite(sample.uptime_ticks) ? sample.uptime_ticks : null,
    download_bps: traffic.download_bps,
    upload_bps: traffic.upload_bps,
    cpu_usage: usage?.cpu_usage ?? null,
    memory_usage: usage?.memory_usage ?? null
  };
}

async function api(path, options = {}) {
  const res = await fetch(SERVER_URL + path, {
    ...options,
    headers: { "Content-Type": "application/json", "X-Agent-Key": AGENT_KEY },
    signal: AbortSignal.timeout(20000)
  });
  if (!res.ok) throw new Error(`${path} returned ${res.status}`);
  return res.json();
}

let busy = false;
async function cycle() {
  if (busy) return;
  busy = true;
  try {
    const devices = await api("/api/agent/devices");
    const results = await Promise.all(devices.map(checkDevice));
    const { saved } = await api("/api/agent/results", { method: "POST", body: JSON.stringify({ results }) });
    const online = results.filter(r => r.online).length;
    console.log(`${new Date().toLocaleTimeString()} checked ${results.length}, online ${online}, saved ${saved}`);
  } catch (e) {
    console.error("Agent error:", e.message);
  } finally {
    busy = false;
  }
}

console.log(`NETWATCH Agent -> ${SERVER_URL}`);
cycle();
setInterval(cycle, Math.max(30, Number(process.env.SNMP_POLL_INTERVAL_SECONDS || 60)) * 1000);
