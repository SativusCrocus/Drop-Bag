-- DropBag D1 Schema (3 minimal tables)
-- 1. bags: Core onboarding workspace & compiled Brand Kit state
-- 2. capability_tokens: Split cryptographic capabilities (drop_token / kit_token / owner_token) + optional 4-digit PIN
-- 3. quarantined_secrets: AES-256-GCM encrypted 24-hour burn-after-read secret drawer

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS bags (
  id TEXT PRIMARY KEY,
  client_name TEXT NOT NULL,
  agency_name TEXT NOT NULL DEFAULT 'Independent Studio',
  status TEXT NOT NULL DEFAULT 'awaiting_drop' CHECK (status IN ('awaiting_drop', 'compiling', 'compiled', 'failed')),
  version INTEGER NOT NULL DEFAULT 0,
  manifest_json TEXT,
  zip_r2_key TEXT,
  source_urls_json TEXT NOT NULL DEFAULT '[]',
  notes_text TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS capability_tokens (
  id TEXT PRIMARY KEY,
  bag_id TEXT NOT NULL REFERENCES bags(id) ON DELETE CASCADE,
  token_type TEXT NOT NULL CHECK (token_type IN ('drop_token', 'kit_token', 'owner_token')),
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  pin_hash TEXT,
  rotated_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_capability_tokens_bag_type
  ON capability_tokens(bag_id, token_type)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_capability_tokens_hash
  ON capability_tokens(token_hash)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS quarantined_secrets (
  id TEXT PRIMARY KEY,
  bag_id TEXT NOT NULL REFERENCES bags(id) ON DELETE CASCADE,
  secret_type TEXT NOT NULL,
  label TEXT NOT NULL,
  source_file TEXT NOT NULL,
  redaction_placeholder TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  entropy_score REAL NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  burned_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_quarantined_secrets_bag_active
  ON quarantined_secrets(bag_id, expires_at)
  WHERE burned_at IS NULL;
