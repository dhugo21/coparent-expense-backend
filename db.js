const Database = require('better-sqlite3');
const crypto = require('crypto');

const db = new Database('coparent_expenses.db');

db.exec(`
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS expenses (
    id TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    currency TEXT NOT NULL DEFAULT 'ETB',
    paid_by_user_id TEXT NOT NULL,
    split_ratio_payer REAL NOT NULL DEFAULT 0.5,
    expense_date TEXT NOT NULL,
    receipt_ref TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    synced_at TEXT
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    before_json TEXT,
    after_json TEXT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
`);

function computeHash(payload) {
  return crypto.createHash('sha256').update(payload).digest('hex');
}

function appendAuditLog({ entityType, entityId, action, actorId, deviceId, beforeObj, afterObj }) {
  const lastRow = db
    .prepare('SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1')
    .get();

  const prevHash = lastRow ? lastRow.entry_hash : 'GENESIS';
  const createdAt = new Date().toISOString();
  const beforeJson = beforeObj ? JSON.stringify(beforeObj) : null;
  const afterJson = afterObj ? JSON.stringify(afterObj) : null;

  const rawToHash = JSON.stringify({
    entityType,
    entityId,
    action,
    actorId,
    deviceId,
    beforeJson,
    afterJson,
    prevHash,
    createdAt
  });

  const entryHash = computeHash(rawToHash);

  db.prepare(`
    INSERT INTO audit_logs (
      entity_type, entity_id, action, actor_id, device_id,
      before_json, after_json, prev_hash, entry_hash, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    entityType,
    entityId,
    action,
    actorId,
    deviceId,
    beforeJson,
    afterJson,
    prevHash,
    entryHash,
    createdAt
  );

  return { prevHash, entryHash, createdAt };
}

module.exports = { db, appendAuditLog, computeHash };
