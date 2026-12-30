-- WhiteDNS observation schema (Phase 6 SQLite/Postgres). Phase 1 writes JSONL.
CREATE TABLE IF NOT EXISTS targets (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  qname TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  resolver TEXT NOT NULL,
  transport TEXT NOT NULL,
  rcode INTEGER,
  flags TEXT,
  rtt_ms INTEGER,
  ts INTEGER NOT NULL,
  packet_sha256 TEXT
);
CREATE TABLE IF NOT EXISTS records (
  id INTEGER PRIMARY KEY,
  observation_id INTEGER NOT NULL,
  owner TEXT,
  type INTEGER,
  ttl INTEGER,
  rdata_text TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  severity TEXT,
  confidence TEXT,
  class TEXT,
  ts INTEGER NOT NULL
);

-- Additive telemetry, baseline, policy, and GRC workpaper tables (v2 extensions).
CREATE TABLE IF NOT EXISTS observation_telemetry (
  id INTEGER PRIMARY KEY,
  observation_id INTEGER NOT NULL REFERENCES observations(id),
  vantage_point TEXT,
  apex_domain TEXT,
  fqdn_len INTEGER,
  max_label_len INTEGER,
  shannon_entropy REAL,
  bigram_score REAL,
  ede_code INTEGER,
  ede_text TEXT,
  cd_flag INTEGER DEFAULT 0,
  tier TEXT,
  gates_passed TEXT,
  single_vantage INTEGER DEFAULT 0,
  evidence_ref TEXT
);

CREATE TABLE IF NOT EXISTS baselines (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  vantage_point TEXT,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  sample_count INTEGER NOT NULL DEFAULT 0,
  nxdomain_ratio REAL,
  median_rtt_ms REAL,
  mad_rtt_ms REAL,
  entropy_p95 REAL,
  fqdn_len_p95 REAL,
  median_ttl INTEGER,
  qtype_mix_json TEXT
);

CREATE TABLE IF NOT EXISTS suppression_rules (
  id INTEGER PRIMARY KEY,
  rule_id TEXT NOT NULL,
  domain_pattern TEXT NOT NULL,
  reason TEXT,
  owner TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS authorized_sinkholes (
  id INTEGER PRIMARY KEY,
  ip_or_cidr TEXT NOT NULL UNIQUE,
  policy_name TEXT,
  description TEXT,
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS grc_workpapers (
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  posture TEXT NOT NULL,
  fault_score INTEGER NOT NULL,
  source_audit_digest TEXT NOT NULL,
  generated_at_utc TEXT NOT NULL,
  payload_json TEXT NOT NULL
);
