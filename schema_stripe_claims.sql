CREATE TABLE IF NOT EXISTS stripe_key_claims (
  session_id TEXT PRIMARY KEY,
  raw_api_key TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  credited_micro_units INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  claimed_at TEXT
);