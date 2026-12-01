import type { DatabaseSync } from 'node:sqlite';
import {
  GENESIS_PREV_HASH,
  SequenceConflictError,
  type AuditRecord,
  type AuditStore,
  type ListOptions,
} from '@scope-guard/audit';

export function createSqliteAuditStore(db: DatabaseSync): AuditStore {
  const selectHead = db.prepare(
    `SELECT record_json FROM audit_records
     WHERE engagement_id = ?
     ORDER BY seq DESC
     LIMIT 1`
  );

  const insertRecord = db.prepare(
    `INSERT INTO audit_records
     (engagement_id, seq, timestamp, prev_hash, hash, type, record_json)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );

  const selectRange = db.prepare(
    `SELECT record_json FROM audit_records
     WHERE engagement_id = ? AND seq >= ?
     ORDER BY seq ASC
     LIMIT ?`
  );

  return {
    async head(engagementId: string): Promise<AuditRecord | null> {
      const row = selectHead.get(engagementId) as
        { record_json: string } | undefined;
      return row ? (JSON.parse(row.record_json) as AuditRecord) : null;
    },

    async append(record: AuditRecord): Promise<void> {
      db.exec('BEGIN IMMEDIATE;');
      try {
        const row = selectHead.get(record.engagementId) as
          { record_json: string } | undefined;
        const current = row
          ? (JSON.parse(row.record_json) as AuditRecord)
          : null;
        const expectedSeq = current === null ? 0 : current.seq + 1;
        const expectedPrevHash =
          current === null ? GENESIS_PREV_HASH : current.hash;

        if (
          record.seq !== expectedSeq ||
          record.prevHash !== expectedPrevHash
        ) {
          throw new SequenceConflictError(
            `Expected seq=${expectedSeq} prevHash=${expectedPrevHash}, got seq=${record.seq} prevHash=${record.prevHash}`
          );
        }

        insertRecord.run(
          record.engagementId,
          record.seq,
          record.timestamp,
          record.prevHash,
          record.hash,
          record.type,
          JSON.stringify(record)
        );
        db.exec('COMMIT;');
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore rollback error if transaction already closed
        }
        throw err;
      }
    },

    async list(
      engagementId: string,
      options: ListOptions = {}
    ): Promise<readonly AuditRecord[]> {
      const fromSeq = options.fromSeq ?? 0;
      const limit = options.limit ?? 1000;
      const rows = selectRange.all(engagementId, fromSeq, limit) as Array<{
        record_json: string;
      }>;
      return rows.map(r => JSON.parse(r.record_json) as AuditRecord);
    },
  };
}
