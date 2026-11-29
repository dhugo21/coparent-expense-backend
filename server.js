const express = require('express');
const crypto = require('crypto');
const { db, appendAuditLog, computeHash } = require('./db');

const app = express();
app.use(express.json());

app.post('/api/expenses', (req, res) => {
  const {
    family_id,
    category,
    title,
    amount_cents,
    currency = 'ETB',
    paid_by_user_id,
    split_ratio_payer = 0.5,
    expense_date,
    receipt_ref = null,
    actor_id,
    device_id = 'android-termux'
  } = req.body;

  if (!family_id || !category || !title || !amount_cents || !paid_by_user_id || !expense_date || !actor_id) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();

  const createTx = db.transaction(() => {
    db.prepare(`
      INSERT INTO expenses (
        id, family_id, category, title, amount_cents, currency,
        paid_by_user_id, split_ratio_payer, expense_date, receipt_ref,
        status, version, created_by, created_at, updated_at, synced_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, ?, ?)
    `).run(
      id,
      family_id,
      category,
      title,
      amount_cents,
      currency,
      paid_by_user_id,
      split_ratio_payer,
      expense_date,
      receipt_ref,
      actor_id,
      now,
      now,
      now
    );

    const createdRow = db.prepare('SELECT * FROM expenses WHERE id = ?').get(id);

    appendAuditLog({
      entityType: 'expense',
      entityId: id,
      action: 'CREATE',
      actorId: actor_id,
      deviceId: device_id,
      beforeObj: null,
      afterObj: createdRow
    });

    return createdRow;
  });

  const expense = createTx();
  res.status(201).json({ expense });
});

app.get('/api/families/:familyId/expenses', (req, res) => {
  const rows = db
    .prepare('SELECT * FROM expenses WHERE family_id = ? ORDER BY expense_date DESC, created_at DESC')
    .all(req.params.familyId);

  res.json({ count: rows.length, expenses: rows });
});

app.get('/api/audit/verify', (req, res) => {
  const logs = db.prepare('SELECT * FROM audit_logs ORDER BY seq ASC').all();
  let expectedPrevHash = 'GENESIS';

  for (const log of logs) {
    if (log.prev_hash !== expectedPrevHash) {
      return res.status(409).json({
        valid: false,
        brokenAtSeq: log.seq,
        reason: 'prev_hash mismatch'
      });
    }

    const recomputed = computeHash(
      JSON.stringify({
        entityType: log.entity_type,
        entityId: log.entity_id,
        action: log.action,
        actorId: log.actor_id,
        deviceId: log.device_id,
        beforeJson: log.before_json,
        afterJson: log.after_json,
        prevHash: log.prev_hash,
        createdAt: log.created_at
      })
    );

    if (recomputed !== log.entry_hash) {
      return res.status(409).json({
        valid: false,
        brokenAtSeq: log.seq,
        reason: 'entry_hash tampered'
      });
    }

    expectedPrevHash = log.entry_hash;
  }

  res.json({
    valid: true,
    totalAuditRecords: logs.length,
    latestHash: expectedPrevHash
  });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Co-Parenting Expense Backend running on port ${PORT}`);
});
        
