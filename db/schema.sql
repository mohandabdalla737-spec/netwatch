CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(160) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'admin' CHECK (role IN ('admin','operator','viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
  id BIGSERIAL PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  ip_address INET NOT NULL,
  type VARCHAR(40) NOT NULL DEFAULT 'Other',
  vendor VARCHAR(80) DEFAULT '',
  location VARCHAR(120) DEFAULT '',
  description TEXT DEFAULT '',
  snmp_version VARCHAR(10) NOT NULL DEFAULT '2c',
  snmp_community TEXT NOT NULL DEFAULT 'public',
  status VARCHAR(20) NOT NULL DEFAULT 'unknown' CHECK (status IN ('online','offline','unknown')),
  last_seen TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS metrics (
  id BIGSERIAL PRIMARY KEY,
  device_id BIGINT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  latency_ms NUMERIC(10,2),
  uptime_ticks BIGINT,
  cpu_usage NUMERIC(5,2),
  memory_usage NUMERIC(5,2),
  download_bps BIGINT,
  upload_bps BIGINT,
  sampled_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS metrics_device_sampled_idx ON metrics(device_id, sampled_at DESC);

CREATE TABLE IF NOT EXISTS alerts (
  id BIGSERIAL PRIMARY KEY,
  device_id BIGINT REFERENCES devices(id) ON DELETE SET NULL,
  severity VARCHAR(20) NOT NULL DEFAULT 'warning' CHECK (severity IN ('info','warning','critical')),
  title VARCHAR(180) NOT NULL,
  message TEXT NOT NULL,
  is_resolved BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS alerts_created_idx ON alerts(created_at DESC);
