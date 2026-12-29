"""SQLite 表结构（概要设计 §4.2，五表：task / clause_result / evidence / clause_extraction / report）。"""

from __future__ import annotations

SCHEMA_VERSION = "1"

DDL = """
CREATE TABLE IF NOT EXISTS task (
  id TEXT PRIMARY KEY,
  apk_filename TEXT NOT NULL,
  apk_sha256 TEXT NOT NULL,
  apk_size INTEGER NOT NULL,
  policy_source TEXT NOT NULL DEFAULT 'auto',
  policy_sha256 TEXT,
  policy_text TEXT,
  policy_meta_json TEXT NOT NULL DEFAULT '{}',
  facts_json TEXT NOT NULL DEFAULT '{}',
  features_text TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  stage TEXT NOT NULL DEFAULT 'queued',
  progress INTEGER NOT NULL DEFAULT 0,
  error_code TEXT, error_message TEXT,
  degraded INTEGER NOT NULL DEFAULT 0,
  rule_version TEXT NOT NULL, prompt_version TEXT NOT NULL, model_name TEXT,
  latency_ms INTEGER, tokens_in INTEGER DEFAULT 0, tokens_out INTEGER DEFAULT 0,
  cost_estimate REAL DEFAULT 0,
  created_at TEXT NOT NULL, finished_at TEXT,
  fingerprint TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_task_fp ON task(apk_sha256, prompt_version, rule_version, status);
CREATE INDEX IF NOT EXISTS idx_task_finished ON task(status, finished_at);

CREATE TABLE IF NOT EXISTS clause_result (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
  clause_id TEXT NOT NULL, clause_class TEXT NOT NULL,
  verdict TEXT NOT NULL, reason_code TEXT NOT NULL, display_text TEXT NOT NULL,
  confidence REAL, rule_factor_json TEXT NOT NULL DEFAULT '{}',
  missing_categories_json TEXT NOT NULL DEFAULT '[]',
  evidence_refs_json TEXT NOT NULL DEFAULT '[]',
  rule_version TEXT NOT NULL, decided_at TEXT NOT NULL,
  missing_subjects_json TEXT NOT NULL DEFAULT '[]',
  prompt_version TEXT NOT NULL DEFAULT '',
  UNIQUE(task_id, clause_id)
);
CREATE INDEX IF NOT EXISTS idx_result_task ON clause_result(task_id);

CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
  clause_id TEXT NOT NULL, subject TEXT NOT NULL, declared INTEGER NOT NULL,
  quote TEXT NOT NULL DEFAULT '', char_start INTEGER, char_end INTEGER,
  chunk_id TEXT, confidence REAL, excluded INTEGER NOT NULL DEFAULT 0,
  exclude_reason TEXT,
  ref TEXT NOT NULL DEFAULT '',
  section TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_evidence_task ON evidence(task_id, clause_id);

CREATE TABLE IF NOT EXISTS clause_extraction (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
  clause_id TEXT NOT NULL, vote_index INTEGER NOT NULL, raw_json TEXT NOT NULL,
  valid INTEGER NOT NULL DEFAULT 0, rule_failed TEXT, confidence REAL,
  model_name TEXT, prompt_version TEXT NOT NULL,
  tokens_in INTEGER DEFAULT 0, tokens_out INTEGER DEFAULT 0, latency_ms INTEGER,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_extraction_task ON clause_extraction(task_id, clause_id);

CREATE TABLE IF NOT EXISTS report (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES task(id) ON DELETE CASCADE,
  format TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
  template_version TEXT NOT NULL, generated_at TEXT NOT NULL,
  UNIQUE(task_id, format)
);
"""

TABLES = ("task", "clause_result", "evidence", "clause_extraction", "report")
