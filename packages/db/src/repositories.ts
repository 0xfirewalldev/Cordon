import type { DatabaseSync } from 'node:sqlite';
import type { Actor } from '@scope-guard/audit';
import type { ConnectionLogEntry } from '@scope-guard/egress-proxy';
import type { ScopeVersionType, ToolClassEnum } from '@scope-guard/scope';

export type EngagementStatus = 'draft' | 'active' | 'paused' | 'closed';

export interface StoredEngagement {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly status: EngagementStatus;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly createdBy: Actor;
}

export interface StoredScopeVersion {
  readonly id: string;
  readonly engagementId: string;
  readonly hash: string;
  readonly version: ScopeVersionType;
  readonly createdAt: number;
  readonly createdBy: Actor;
}

export interface StoredRun {
  readonly id: string;
  readonly engagementId: string;
  readonly tool: string;
  readonly toolClass: ToolClassEnum;
  readonly target: string;
  readonly scopeVersionId: string;
  readonly scopeVersionHash: string;
  readonly status: string;
  readonly exitCode?: number;
  readonly startedAt: number;
  readonly finishedAt?: number;
  readonly outputText?: string;
}

export function createEngagementRepo(db: DatabaseSync) {
  const insertStmt = db.prepare(
    `INSERT INTO engagements (id, name, description, status, created_at, updated_at, created_by_json)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  const getStmt = db.prepare(`SELECT * FROM engagements WHERE id = ?`);
  const listStmt = db.prepare(
    `SELECT * FROM engagements ORDER BY created_at DESC`
  );
  const updateStatusStmt = db.prepare(
    `UPDATE engagements SET status = ?, updated_at = ? WHERE id = ?`
  );

  const mapRow = (row: Record<string, unknown>): StoredEngagement => ({
    id: row.id as string,
    name: row.name as string,
    description: row.description as string,
    status: row.status as EngagementStatus,
    createdAt: row.created_at as number,
    updatedAt: row.updated_at as number,
    createdBy: JSON.parse(row.created_by_json as string) as Actor,
  });

  return {
    create(input: StoredEngagement): StoredEngagement {
      insertStmt.run(
        input.id,
        input.name,
        input.description,
        input.status,
        input.createdAt,
        input.updatedAt,
        JSON.stringify(input.createdBy)
      );
      return input;
    },
    get(id: string): StoredEngagement | null {
      const row = getStmt.get(id) as Record<string, unknown> | undefined;
      return row ? mapRow(row) : null;
    },
    list(): readonly StoredEngagement[] {
      return (listStmt.all() as Array<Record<string, unknown>>).map(mapRow);
    },
    updateStatus(
      id: string,
      status: EngagementStatus,
      updatedAt: number
    ): void {
      updateStatusStmt.run(status, updatedAt, id);
    },
  };
}

export function createScopeVersionRepo(db: DatabaseSync) {
  const insertStmt = db.prepare(
    `INSERT INTO scope_versions (id, engagement_id, hash, version_json, created_at, created_by_json)
     VALUES (?, ?, ?, ?, ?, ?)`
  );
  const getStmt = db.prepare(`SELECT * FROM scope_versions WHERE id = ?`);
  const listByEngagementStmt = db.prepare(
    `SELECT * FROM scope_versions WHERE engagement_id = ? ORDER BY created_at DESC`
  );

  const mapRow = (row: Record<string, unknown>): StoredScopeVersion => ({
    id: row.id as string,
    engagementId: row.engagement_id as string,
    hash: row.hash as string,
    version: JSON.parse(row.version_json as string) as ScopeVersionType,
    createdAt: row.created_at as number,
    createdBy: JSON.parse(row.created_by_json as string) as Actor,
  });

  return {
    save(input: StoredScopeVersion): StoredScopeVersion {
      insertStmt.run(
        input.id,
        input.engagementId,
        input.hash,
        JSON.stringify(input.version),
        input.createdAt,
        JSON.stringify(input.createdBy)
      );
      return input;
    },
    get(id: string): StoredScopeVersion | null {
      const row = getStmt.get(id) as Record<string, unknown> | undefined;
      return row ? mapRow(row) : null;
    },
    listByEngagement(engagementId: string): readonly StoredScopeVersion[] {
      return (
        listByEngagementStmt.all(engagementId) as Array<Record<string, unknown>>
      ).map(mapRow);
    },
  };
}

export function createRunRepo(db: DatabaseSync) {
  const insertRunStmt = db.prepare(
    `INSERT INTO runs (id, engagement_id, tool, tool_class, target, scope_version_id, scope_version_hash, status, exit_code, started_at, finished_at, output_text)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const listRunsStmt = db.prepare(
    `SELECT * FROM runs WHERE engagement_id = ? ORDER BY started_at DESC`
  );
  const insertConnStmt = db.prepare(
    `INSERT INTO connection_logs (run_id, seq, timestamp, protocol, method, raw_target, ip, port, host_header, allowed, reason, status_code, error)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const listConnByRunStmt = db.prepare(
    `SELECT * FROM connection_logs WHERE run_id = ? ORDER BY seq ASC`
  );
  const listConnByEngagementStmt = db.prepare(
    `SELECT c.* FROM connection_logs c
     INNER JOIN runs r ON r.id = c.run_id
     WHERE r.engagement_id = ?
     ORDER BY c.timestamp ASC, c.seq ASC`
  );

  const mapRun = (row: Record<string, unknown>): StoredRun => ({
    id: row.id as string,
    engagementId: row.engagement_id as string,
    tool: row.tool as string,
    toolClass: row.tool_class as ToolClassEnum,
    target: row.target as string,
    scopeVersionId: row.scope_version_id as string,
    scopeVersionHash: row.scope_version_hash as string,
    status: row.status as string,
    ...(row.exit_code !== null ? { exitCode: row.exit_code as number } : {}),
    startedAt: row.started_at as number,
    ...(row.finished_at !== null
      ? { finishedAt: row.finished_at as number }
      : {}),
    ...(row.output_text !== null
      ? { outputText: row.output_text as string }
      : {}),
  });

  const mapConn = (
    row: Record<string, unknown>
  ): ConnectionLogEntry & { readonly runId: string } => ({
    runId: row.run_id as string,
    seq: row.seq as number,
    timestamp: row.timestamp as number,
    protocol: row.protocol as 'connect' | 'http',
    method: row.method as string,
    rawTarget: row.raw_target as string,
    ip: (row.ip as string | null) ?? null,
    port: (row.port as number | null) ?? null,
    ...(row.host_header !== null
      ? { hostHeader: row.host_header as string }
      : {}),
    allowed: (row.allowed as number) === 1,
    reason: row.reason as ConnectionLogEntry['reason'],
    statusCode: row.status_code as number,
    ...(row.error !== null ? { error: row.error as string } : {}),
  });

  return {
    saveRun(run: StoredRun, logs: readonly ConnectionLogEntry[] = []): void {
      db.exec('BEGIN IMMEDIATE;');
      try {
        insertRunStmt.run(
          run.id,
          run.engagementId,
          run.tool,
          run.toolClass,
          run.target,
          run.scopeVersionId,
          run.scopeVersionHash,
          run.status,
          run.exitCode ?? null,
          run.startedAt,
          run.finishedAt ?? null,
          run.outputText ?? null
        );
        for (const log of logs) {
          insertConnStmt.run(
            run.id,
            log.seq,
            log.timestamp,
            log.protocol,
            log.method,
            log.rawTarget,
            log.ip,
            log.port,
            log.hostHeader ?? null,
            log.allowed ? 1 : 0,
            log.reason,
            log.statusCode,
            log.error ?? null
          );
        }
        db.exec('COMMIT;');
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      }
    },
    listByEngagement(engagementId: string): readonly StoredRun[] {
      return (
        listRunsStmt.all(engagementId) as Array<Record<string, unknown>>
      ).map(mapRun);
    },
    listConnectionsByRun(runId: string): readonly ConnectionLogEntry[] {
      return (
        listConnByRunStmt.all(runId) as Array<Record<string, unknown>>
      ).map(mapConn);
    },
    listConnectionsByEngagement(
      engagementId: string
    ): readonly (ConnectionLogEntry & { readonly runId: string })[] {
      return (
        listConnByEngagementStmt.all(engagementId) as Array<
          Record<string, unknown>
        >
      ).map(mapConn);
    },
  };
}
