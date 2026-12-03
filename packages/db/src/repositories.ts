import type { DatabaseSync } from 'node:sqlite';
import type { Actor } from '@scope-guard/audit';
import type { ConnectionLogEntry } from '@scope-guard/egress-proxy';
import type { ScopeVersionType, ToolClassEnum } from '@scope-guard/scope';

export type EngagementStatus = 'draft' | 'active' | 'paused' | 'closed';
export type EngagementRole = 'lead' | 'approver' | 'tester';

export interface StoredEngagementMember {
  readonly engagementId: string;
  readonly actor: Actor;
  readonly role: EngagementRole;
  readonly assignedAt: number;
  readonly assignedBy: Actor;
}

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
  const updateRunStmt = db.prepare(
    `UPDATE runs SET status = ?, exit_code = ?, finished_at = ?, output_text = ? WHERE id = ?`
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
  const countActiveGlobalStmt = db.prepare(
    `SELECT COUNT(*) AS cnt FROM runs WHERE status = 'running'`
  );
  const countActiveByEngStmt = db.prepare(
    `SELECT COUNT(*) AS cnt FROM runs WHERE engagement_id = ? AND status = 'running'`
  );
  const countRecentByEngStmt = db.prepare(
    `SELECT COUNT(*) AS cnt FROM runs WHERE engagement_id = ? AND started_at >= ?`
  );
  const reapStaleRunsStmt = db.prepare(
    `UPDATE runs
     SET status = 'timed_out',
         exit_code = 1,
         finished_at = ?,
         output_text = ?
     WHERE status = 'running' AND started_at < ?`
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
    updateRun(run: StoredRun, logs: readonly ConnectionLogEntry[] = []): void {
      db.exec('BEGIN IMMEDIATE;');
      try {
        updateRunStmt.run(
          run.status,
          run.exitCode ?? null,
          run.finishedAt ?? null,
          run.outputText ?? null,
          run.id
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
    countActiveGlobal(): number {
      const row = countActiveGlobalStmt.get() as { cnt: number } | undefined;
      return row?.cnt ?? 0;
    },
    countActiveByEngagement(engagementId: string): number {
      const row = countActiveByEngStmt.get(engagementId) as
        | { cnt: number }
        | undefined;
      return row?.cnt ?? 0;
    },
    countRecentByEngagement(engagementId: string, sinceMs: number): number {
      const row = countRecentByEngStmt.get(engagementId, sinceMs) as
        | { cnt: number }
        | undefined;
      return row?.cnt ?? 0;
    },
    reapStaleRuns(cutoffMs: number, finishedAt = Date.now()): number {
      const res = reapStaleRunsStmt.run(
        finishedAt,
        JSON.stringify({
          error: 'Run reaped after process restart or timeout',
        }),
        cutoffMs
      );
      return Number(res.changes ?? 0);
    },
  };
}

export function createMembershipRepo(db: DatabaseSync) {
  const assignStmt = db.prepare(
    `INSERT OR IGNORE INTO engagement_members
      (engagement_id, actor_kind, actor_id, role, assigned_at, assigned_by_kind, assigned_by_id)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  const revokeStmt = db.prepare(
    `DELETE FROM engagement_members
     WHERE engagement_id = ? AND actor_kind = ? AND actor_id = ? AND role = ?`
  );
  const listByEngagementStmt = db.prepare(
    `SELECT * FROM engagement_members WHERE engagement_id = ? ORDER BY assigned_at ASC`
  );
  const listRolesStmt = db.prepare(
    `SELECT role FROM engagement_members
     WHERE engagement_id = ? AND actor_kind = ? AND actor_id = ?`
  );
  const listEngagementIdsForActorStmt = db.prepare(
    `SELECT DISTINCT engagement_id FROM engagement_members
     WHERE actor_kind = ? AND actor_id = ?`
  );

  const mapRow = (row: Record<string, unknown>): StoredEngagementMember => ({
    engagementId: row.engagement_id as string,
    actor: {
      kind: row.actor_kind as Actor['kind'],
      id: row.actor_id as string,
    },
    role: row.role as EngagementRole,
    assignedAt: row.assigned_at as number,
    assignedBy: {
      kind: row.assigned_by_kind as Actor['kind'],
      id: row.assigned_by_id as string,
    },
  });

  return {
    assign(input: StoredEngagementMember): void {
      assignStmt.run(
        input.engagementId,
        input.actor.kind,
        input.actor.id,
        input.role,
        input.assignedAt,
        input.assignedBy.kind,
        input.assignedBy.id
      );
    },
    revoke(engagementId: string, actor: Actor, role: EngagementRole): void {
      revokeStmt.run(engagementId, actor.kind, actor.id, role);
    },
    listByEngagement(engagementId: string): readonly StoredEngagementMember[] {
      return (
        listByEngagementStmt.all(engagementId) as Array<Record<string, unknown>>
      ).map(mapRow);
    },
    getRoles(engagementId: string, actor: Actor): readonly EngagementRole[] {
      return (
        listRolesStmt.all(engagementId, actor.kind, actor.id) as Array<{
          role: EngagementRole;
        }>
      ).map((r) => r.role);
    },
    hasRole(
      engagementId: string,
      actor: Actor,
      role: EngagementRole
    ): boolean {
      return this.getRoles(engagementId, actor).includes(role);
    },
    hasAnyRole(engagementId: string, actor: Actor): boolean {
      return this.getRoles(engagementId, actor).length > 0;
    },
    listEngagementIdsForActor(actor: Actor): readonly string[] {
      return (
        listEngagementIdsForActorStmt.all(actor.kind, actor.id) as Array<{
          engagement_id: string;
        }>
      ).map((r) => r.engagement_id);
    },
  };
}

export function createSessionRevocationRepo(db: DatabaseSync) {
  const insertStmt = db.prepare(
    `INSERT OR IGNORE INTO revoked_sessions (jti, expires_at) VALUES (?, ?)`
  );
  const checkStmt = db.prepare(
    `SELECT 1 FROM revoked_sessions WHERE jti = ? LIMIT 1`
  );
  const pruneStmt = db.prepare(
    `DELETE FROM revoked_sessions WHERE expires_at <= ?`
  );

  return {
    revoke(jti: string, expiresAt: number): void {
      insertStmt.run(jti, expiresAt);
    },
    isRevoked(jti: string): boolean {
      return checkStmt.get(jti) !== undefined;
    },
    prune(now = Date.now()): void {
      pruneStmt.run(now);
    },
  };
}
