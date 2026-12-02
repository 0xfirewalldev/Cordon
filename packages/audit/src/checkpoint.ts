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
}): CheckpointAnchor {
  const secretBuf =
    typeof options.secret === 'string'
      ? Buffer.from(options.secret, 'utf8')
      : options.secret;

  fs.mkdirSync(path.dirname(options.filePath), { recursive: true, mode: 0o700 });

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
    },

    getExpectedHead(engagementId: string): ChainHead | undefined {
      if (!fs.existsSync(options.filePath)) {
        return undefined;
      }
      const raw = fs.readFileSync(options.filePath, 'utf8');
      let best: ChainHead | undefined;
      for (const line of raw.split('\n')) {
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
        if (
          parsed.engagementId === engagementId &&
          (best === undefined || parsed.seq > best.seq)
        ) {
          best = { seq: parsed.seq, hash: parsed.hash };
        }
      }
      return best;
    },
  };
}
