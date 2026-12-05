import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ChainHead } from './chain';
import type { AuditRecord } from './types';

export interface SignedCheckpoint {
  readonly engagementId: string;
  readonly seq: number;
  readonly hash: string;
  readonly timestamp: number;
  readonly sig: string;
}

export interface CheckpointAnchor {
  record(record: AuditRecord): void;
  getExpectedHead(engagementId: string): ChainHead | undefined;
}

function signCheckpointPayload(
  engagementId: string,
  seq: number,
  hash: string,
  timestamp: number,
  secret: Buffer
): string {
  return crypto
    .createHmac('sha256', secret)
    .update(`${engagementId}:${seq}:${hash}:${timestamp}`)
    .digest('hex');
}

export function createFileCheckpointAnchor(options: {
  readonly filePath: string;
  readonly secret: string | Buffer;
  /** Optional external append-only sink (e.g. WORM storage or remote syslog). */
  readonly onCheckpoint?: (entry: SignedCheckpoint) => void;
}): CheckpointAnchor {
  const secretBuf =
    typeof options.secret === 'string'
      ? Buffer.from(options.secret, 'utf8')
      : options.secret;

  fs.mkdirSync(path.dirname(options.filePath), { recursive: true, mode: 0o700 });

  const cache = new Map<string, ChainHead>();
  let readOffset = 0;

  function syncFromDisk(): void {
    if (!fs.existsSync(options.filePath)) {
      return;
    }
    const stat = fs.statSync(options.filePath);
    if (stat.size < readOffset) {
      // A shorter log would rewind the head to an older record, hiding the
      // records that were removed. Fail instead of silently trusting it.
      throw new Error('Checkpoint anchor log was truncated');
    }
    if (stat.size === readOffset) {
      return;
    }

    const fd = fs.openSync(options.filePath, 'r');
    try {
      const length = stat.size - readOffset;
      const buf = Buffer.allocUnsafe(length);
      fs.readSync(fd, buf, 0, length, readOffset);
      const chunk = buf.toString('utf8');
      const lastNewline = chunk.lastIndexOf('\n');
      if (lastNewline === -1) {
        return;
      }
      const complete = chunk.slice(0, lastNewline + 1);
      readOffset += Buffer.byteLength(complete, 'utf8');

      for (const line of complete.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let parsed: SignedCheckpoint;
        try {
          parsed = JSON.parse(trimmed) as SignedCheckpoint;
        } catch {
          throw new Error('Corrupted checkpoint anchor log');
        }
        const expectedSig = signCheckpointPayload(
          parsed.engagementId,
          parsed.seq,
          parsed.hash,
          parsed.timestamp,
          secretBuf
        );
        const a = Buffer.from(parsed.sig, 'hex');
        const b = Buffer.from(expectedSig, 'hex');
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          throw new Error('Checkpoint anchor signature verification failed');
        }
        const prev = cache.get(parsed.engagementId);
        if (prev === undefined || parsed.seq > prev.seq) {
          cache.set(parsed.engagementId, { seq: parsed.seq, hash: parsed.hash });
        }
      }
    } finally {
      fs.closeSync(fd);
    }
  }

  return {
    record(record: AuditRecord): void {
      const sig = signCheckpointPayload(
        record.engagementId,
        record.seq,
        record.hash,
        record.timestamp,
        secretBuf
      );
      const entry: SignedCheckpoint = {
        engagementId: record.engagementId,
        seq: record.seq,
        hash: record.hash,
        timestamp: record.timestamp,
        sig,
      };
      fs.appendFileSync(options.filePath, `${JSON.stringify(entry)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      const prev = cache.get(record.engagementId);
      if (prev === undefined || record.seq > prev.seq) {
        cache.set(record.engagementId, { seq: record.seq, hash: record.hash });
      }
      options.onCheckpoint?.(entry);
    },

    getExpectedHead(engagementId: string): ChainHead | undefined {
      syncFromDisk();
      return cache.get(engagementId);
    },
  };
}
