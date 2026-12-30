// ينشئ شركة جديدة مع حساب مديرها ومفتاح الـ Agent الخاص بها
// التشغيل: node create-company.js
require("dotenv").config();
const crypto = require("crypto");
const readline = require("readline/promises");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");

async function main() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is missing in .env");
  console.log(`Database: ${new URL(process.env.DATABASE_URL).host}`);

  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const company = (await rl.question("Company name: ")).trim();
  const name = (await rl.question("Admin name: ")).trim();
  const email = (await rl.question("Admin email: ")).trim().toLowerCase();
  const password = await rl.question("Admin password (10+ characters): ");
  rl.close();
  if (!company || !name || !email || password.length < 10) {
    throw new Error("All fields are required, and the password needs at least 10 characters.");
  }

  const agentKey = crypto.randomBytes(32).toString("hex");
  const agentKeyHash = crypto.createHash("sha256").update(agentKey).digest("hex");
  const passwordHash = await bcrypt.hash(password, 12);

  const pool = new Pool({ connectionString: process.env.DATABASE_URL });
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const c = await db.query("INSERT INTO companies(name,agent_key_hash) VALUES($1,$2) RETURNING id",
      [company, agentKeyHash]);
    await db.query("INSERT INTO users(name,email,password_hash,role,company_id) VALUES($1,$2,$3,'admin',$4)",
      [name, email, passwordHash, c.rows[0].id]);
    await db.query("COMMIT");
    console.log(`\nCompany created. ID: ${c.rows[0].id}`);
    console.log("Agent key (shown only once, keep it secret):");
    console.log(agentKey);
  } catch (e) {
    await db.query("ROLLBACK");
    if (e.code === "23505") throw new Error("This email is already registered.");
    throw e;
  } finally {
    db.release();
    await pool.end();
  }
}

main().catch(e => {
  console.error("Failed:", e.message);
  process.exit(1);
});
