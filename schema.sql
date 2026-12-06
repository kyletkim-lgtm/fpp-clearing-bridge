-- FPP-08-REV2 Zero-Custody Autonomous DI Clearing Bridge
-- Entity: Direct Access Technologies LLC (CAGE: 26UM9 | UEI: QLPEB23M93L5)

CREATE TABLE IF NOT EXISTS tenant_parity_registers (
  tenant_id TEXT NOT NULL,
  currency TEXT NOT NULL,
  scale INTEGER NOT NULL DEFAULT 2 CHECK (scale >= 0 AND scale <= 8),
  micro_units INTEGER NOT NULL DEFAULT 0 CHECK (micro_units >= 0 AND micro_units < 10000),
  total_batches INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, currency)
);

CREATE TABLE IF NOT EXISTS sealed_clearing_batches (
  batch_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  currency TEXT NOT NULL,
  scale INTEGER NOT NULL,
  leg_count INTEGER NOT NULL,
  settled_total_minor TEXT NOT NULL,
  prev_micro_units INTEGER NOT NULL CHECK (prev_micro_units >= 0 AND prev_micro_units < 10000),
  released_minor TEXT NOT NULL,
  next_micro_units INTEGER NOT NULL CHECK (next_micro_units >= 0 AND next_micro_units < 10000),
  header_hex TEXT NOT NULL,
  sha256_provenance TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS billing_metering_ledger (
  tenant_id TEXT NOT NULL,
  billing_period TEXT NOT NULL,
  verified_calls INTEGER NOT NULL DEFAULT 0,
  verified_legs INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, billing_period)
);

CREATE INDEX IF NOT EXISTS idx_batches_tenant_time
  ON sealed_clearing_batches (tenant_id, created_at DESC);