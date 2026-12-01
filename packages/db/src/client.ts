import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  created_by_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_versions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  hash TEXT NOT NULL,
  version_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  created_by_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scope_versions_engagement
  ON scope_versions(engagement_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_records (
  engagement_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  timestamp INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL,
  type TEXT NOT NULL,
  record_json TEXT NOT NULL,
  PRIMARY KEY (engagement_id, seq)
);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  tool TEXT NOT NULL,
  tool_class TEXT NOT NULL,
  target TEXT NOT NULL,
  scope_version_id TEXT NOT NULL,
  scope_version_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  exit_code INTEGER,
  started_at INTEGER NOT NULL,
  finished_at INTEGER,
  output_text TEXT
);

CREATE INDEX IF NOT EXISTS idx_runs_engagement
  ON runs(engagement_id, started_at DESC);

CREATE TABLE IF NOT EXISTS connection_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES runs(id),
  seq INTEGER NOT NULL,
  timestamp INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  method TEXT NOT NULL,
  raw_target TEXT NOT NULL,
  ip TEXT,
  port INTEGER,
  host_header TEXT,
  allowed INTEGER NOT NULL,
  reason TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  error TEXT
);

CREATE INDEX IF NOT EXISTS idx_connection_logs_run
  ON connection_logs(run_id, seq ASC);
`;

export function openDatabase(dbPath = ':memory:'): DatabaseSync {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(SCHEMA_SQL);
  return db;
}
