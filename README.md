# NETWATCH AFRICA — Starter Platform

A bilingual (Arabic/English) network-monitoring web application starter built with Node.js, Express, PostgreSQL, SNMP v2c and an optional AI-compatible API.

## Included
- Arabic/English responsive dashboard
- User registration and login (JWT + bcrypt)
- PostgreSQL schema for users, devices, metrics and alerts
- Device inventory (add/delete; edit API included)
- Ping and SNMP polling; a device is online if it answers either. Response-time metrics
- Repeated alerts are suppressed and resolve automatically when the device recovers
- Alerts for devices that become unreachable or respond slowly
- Traffic chart UI (will populate when traffic counters are implemented)
- AI assistant with live database summary; optional external AI provider configuration

## Requirements
- Node.js 18 or newer
- PostgreSQL 14 or newer
- Network access from this server to monitored devices on UDP port 161
- SNMP v2c enabled on monitored devices

## Setup on Windows (without Docker)

1. Install Node.js LTS and PostgreSQL.
2. Create a PostgreSQL database named `netwatch_db`.
3. Open pgAdmin, select `netwatch_db`, open Query Tool, open `db/schema.sql`, and execute it.
4. Copy `.env.example` to `.env`.
5. Edit `.env` and set your PostgreSQL password in `DATABASE_URL`. Change `JWT_SECRET` to a long random secret.
6. Open PowerShell in this project folder and run:

   ```powershell
   npm install
   npm start
   ```

7. Open `http://localhost:3000`.
8. Choose **Create account** to create the administrator. Registration closes after the first account.

## Add a device
- Sign in, open Devices, then Add device.
- Enter the device name, management IP address, type, location and SNMP v2c community.
- Ensure SNMP is enabled on the device and the computer running NETWATCH AFRICA is allowed to query it.
- The platform polls devices every `SNMP_POLL_INTERVAL_SECONDS` (default 60 seconds). You can also use “Poll devices now”.

## AI setup
The AI assistant works in a local summary/demo mode by default. To connect an external AI provider that supports the OpenAI-compatible Chat Completions API, set:
- `AI_API_URL` — full chat completions endpoint URL
- `AI_API_KEY` — secret key (keep it only in `.env`, never in browser code)
- `AI_MODEL` — provider model identifier

Restart the server after editing `.env`.

## Important limitations before production
- SNMP v2c community strings are stored in the database in this starter. For production, encrypt credentials at rest, restrict database access and use SNMPv3 where supported.
- CPU/RAM OIDs are vendor/model-specific. This starter deliberately does not invent universal CPU/RAM values. Add tested vendor profiles before displaying those metrics.
- Download/upload traffic counters and historical interface-rate calculations are not implemented yet; the chart will show “No data yet” until interface polling is added.
- The starter does not yet include mobile apps, email/SMS/push notifications, multi-tenant customer billing, advanced audit logs, or high availability.
- Do not expose this server directly to the public internet without HTTPS, rate limiting, backups, stronger credential management, and security review.

## Project structure
```
NETWATCH_AFRICA/
  db/schema.sql
  public/index.html
  public/styles.css
  public/app.js
  server.js
  package.json
  .env.example
  README.md
```
