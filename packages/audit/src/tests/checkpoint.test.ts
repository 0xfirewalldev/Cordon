import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createFileCheckpointAnchor } from '../checkpoint';
import type { AuditRecord } from '../types';

const SECRET = 'test-checkpoint-secret';
const dirs: string[] = [];

function tempFile(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'checkpoint-'));
  dirs.push(dir);
  return path.join(dir, 'anchor.jsonl');
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/** The anchor reads only the chain fields; a whole record is not needed. */
function chainRecord(
  engagementId: string,
  seq: number,
  hash: string,
  timestamp: number
): AuditRecord {
  return { engagementId, seq, hash, timestamp } as AuditRecord;
}

function sign(
  engagementId: string,
  seq: number,
  hash: string,
  timestamp: number
): string {
  return crypto
    .createHmac('sha256', SECRET)
    .update(`${engagementId}:${seq}:${hash}:${timestamp}`)
    .digest('hex');
}

function line(
  engagementId: string,
  seq: number,
  hash: string,
  timestamp: number
): string {
  return `${JSON.stringify({
    engagementId,
    seq,
    hash,
    timestamp,
    sig: sign(engagementId, seq, hash, timestamp),
  })}\n`;
}

describe('file checkpoint anchor', () => {
  it('records a head and reloads it from disk', () => {
    const filePath = tempFile();
    const hash = 'a'.repeat(64);
    const anchor = createFileCheckpointAnchor({ filePath, secret: SECRET });

    anchor.record(chainRecord('eng-1', 3, hash, 1000));

    const expected = { seq: 3, hash };
    expect(anchor.getExpectedHead('eng-1')).toEqual(expected);
    expect(
      createFileCheckpointAnchor({ filePath, secret: SECRET }).getExpectedHead(
        'eng-1'
      )
    ).toEqual(expected);
  });

  it('keeps the highest seq from records written by an earlier process', () => {
    const filePath = tempFile();
    const older = 'b'.repeat(64);
    const newest = 'c'.repeat(64);
    fs.writeFileSync(
      filePath,
      line('eng-1', 2, older, 1000) + line('eng-1', 5, newest, 1001)
    );

    expect(
      createFileCheckpointAnchor({ filePath, secret: SECRET }).getExpectedHead(
        'eng-1'
      )
    ).toEqual({ seq: 5, hash: newest });
  });

  it('refuses a log truncated behind the reader', () => {
    const filePath = tempFile();
    const anchor = createFileCheckpointAnchor({ filePath, secret: SECRET });
    anchor.record(chainRecord('eng-1', 1, 'a'.repeat(64), 1000));
    anchor.record(chainRecord('eng-1', 2, 'b'.repeat(64), 1001));
    expect(anchor.getExpectedHead('eng-1')).toEqual({
      seq: 2,
      hash: 'b'.repeat(64),
    });

    // A shorter log would rewind the head to an older record without a word.
    const lines = fs.readFileSync(filePath, 'utf8').trimEnd().split('\n');
    fs.writeFileSync(filePath, `${lines[0]}\n`);

    expect(() => anchor.getExpectedHead('eng-1')).toThrow(/truncated/);
  });

  it('refuses a record whose signature does not match', () => {
    const filePath = tempFile();
    const entry = JSON.parse(line('eng-1', 1, 'a'.repeat(64), 1000)) as {
      sig: string;
    };
    entry.sig = 'f'.repeat(64);
    fs.writeFileSync(filePath, `${JSON.stringify(entry)}\n`);

    expect(() =>
      createFileCheckpointAnchor({ filePath, secret: SECRET }).getExpectedHead(
        'eng-1'
      )
    ).toThrow(/signature/);
  });
});
