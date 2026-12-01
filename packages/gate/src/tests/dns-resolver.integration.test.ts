import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAuditApprovals } from '../approvals';
import { createDnsResolver } from '../dns-resolver';
import { createGate } from '../gate';
import { ENG, NOW, WORKER, approve, makeScope, newLog } from './helpers';
import { startFakeDns } from './fake-dns.test';
import type { Zone } from './fake-dns.test';

// The real node:dns resolver talking to a local UDP server: no internet needed.
const zone: Zone = {
  'www.example.test': { cname: 'cdn.example.test' },
  'cdn.example.test': {
    a: ['192.0.2.10', '192.0.2.11'],
    aaaa: ['2001:db8::10'],
  },
  'plain.example.test': { a: ['192.0.2.20'] },
  'v6only.example.test': { aaaa: ['2001:db8::20'] },
  'broken6.example.test': { a: ['192.0.2.30'], servfail: ['AAAA'] },
  'brokencname.example.test': { a: ['192.0.2.31'], servfail: ['CNAME'] },
  'loop-a.example.test': { cname: 'loop-b.example.test' },
  'loop-b.example.test': { cname: 'loop-a.example.test' },
  'dangling.example.test': { cname: 'gone.example.test' },
  'silent.example.test': { silent: true },
};

let dns: Awaited<ReturnType<typeof startFakeDns>>;
beforeAll(async () => {
  dns = await startFakeDns(zone);
});
afterAll(async () => {
  await dns.close();
});

const resolver = () =>
  createDnsResolver({ servers: [dns.address], timeoutMs: 400 });

describe('createDnsResolver against a real DNS exchange', () => {
  it('follows a CNAME chain and returns IPv4 and IPv6 addresses', async () => {
    expect(await resolver().resolve('www.example.test')).toStrictEqual({
      ips: ['192.0.2.10', '192.0.2.11', '2001:db8::10'],
      cnames: ['cdn.example.test'],
    });
  });

  it('resolves a plain A name and an IPv6-only name', async () => {
    expect(await resolver().resolve('plain.example.test')).toStrictEqual({
      ips: ['192.0.2.20'],
      cnames: [],
    });
    expect(await resolver().resolve('v6only.example.test')).toStrictEqual({
      ips: ['2001:db8::20'],
      cnames: [],
    });
  });

  it('treats NXDOMAIN and a dangling CNAME as "no addresses"', async () => {
    expect(await resolver().resolve('nope.example.test')).toStrictEqual({
      ips: [],
      cnames: [],
    });
    expect(await resolver().resolve('dangling.example.test')).toStrictEqual({
      ips: [],
      cnames: ['gone.example.test'],
    });
  });

  it('fails closed on SERVFAIL for AAAA or CNAME, and on a CNAME loop', async () => {
    await expect(resolver().resolve('broken6.example.test')).rejects.toThrow(
      /ESERVFAIL/
    );
    await expect(
      resolver().resolve('brokencname.example.test')
    ).rejects.toThrow(/ESERVFAIL/);
    await expect(resolver().resolve('loop-a.example.test')).rejects.toThrow(
      /loop/
    );
  });

  it('fails closed on a timeout', async () => {
    await expect(resolver().resolve('silent.example.test')).rejects.toThrow(
      /DNS lookup failed/
    );
  });

  it('asks only about the normalized name, one chain hop at a time', async () => {
    dns.queries.length = 0;
    await resolver().resolve('www.example.test');
    const names = new Set(dns.queries.map(q => q.name));
    expect(names).toStrictEqual(
      new Set(['www.example.test', 'cdn.example.test'])
    );
  });
});

describe('gate with the real resolver', () => {
  const rules = (cdn: boolean) => [
    {
      targetType: 'domain' as const,
      effect: 'include' as const,
      pattern: 'www.example.test',
    },
    ...(cdn
      ? [
          {
            targetType: 'domain' as const,
            effect: 'include' as const,
            pattern: 'cdn.example.test',
          },
        ]
      : []),
    {
      targetType: 'cidr' as const,
      effect: 'include' as const,
      pattern: '192.0.2.0/24',
    },
    {
      targetType: 'cidr' as const,
      effect: 'include' as const,
      pattern: '2001:db8::/32',
    },
  ];

  async function gateFor(scope = makeScope(rules(true))) {
    const log = newLog();
    await approve(log, scope);
    const gate = createGate({
      audit: log,
      approvals: createAuditApprovals(log),
      resolver: resolver(),
      now: () => NOW,
    });
    return { gate, scope, log };
  }
  const request = (target: string, toolClass = 'active-light') => ({
    engagementId: ENG,
    actor: WORKER,
    toolClass,
    target,
  });

  it('allows a target whose whole chain is in scope and pins every address', async () => {
    const { gate, scope } = await gateFor();
    const r = await gate.check(scope, request('www.example.test'));
    expect(r.allowed).toBe(true);
    if (r.allowed)
      expect(r.ips).toStrictEqual(['192.0.2.10', '192.0.2.11', '2001:db8::10']);
  });

  it('denies when a CNAME points at a name outside scope', async () => {
    const scope = makeScope(rules(false));
    const { gate } = await gateFor(scope);
    const r = await gate.check(scope, request('www.example.test'));
    expect(r).toMatchObject({
      allowed: false,
      reasons: ['CNAME_OUT_OF_SCOPE'],
    });
  });

  it('denies when the name resolves outside the included ranges', async () => {
    const scope = makeScope([
      { targetType: 'domain', effect: 'include', pattern: 'www.example.test' },
      { targetType: 'domain', effect: 'include', pattern: 'cdn.example.test' },
      { targetType: 'cidr', effect: 'include', pattern: '192.0.2.0/25' },
    ]);
    const { gate } = await gateFor(scope);
    const r = await gate.check(scope, request('www.example.test'));
    // 192.0.2.10 and .11 are inside /25, but the IPv6 answer is not included
    expect(r).toMatchObject({
      allowed: false,
      reasons: ['RESOLVED_IP_OUT_OF_SCOPE'],
    });
  });

  it('denies an active tool when DNS fails (SERVFAIL on AAAA)', async () => {
    const scope = makeScope([
      {
        targetType: 'domain',
        effect: 'include',
        pattern: 'broken6.example.test',
      },
      { targetType: 'cidr', effect: 'include', pattern: '192.0.2.0/24' },
    ]);
    const { gate } = await gateFor(scope);
    expect(
      await gate.check(scope, request('broken6.example.test'))
    ).toMatchObject({
      allowed: false,
      reasons: ['RESOLUTION_REQUIRED'],
    });
  });

  it('does not touch DNS for passive tools', async () => {
    const { gate, scope } = await gateFor();
    dns.queries.length = 0;
    const r = await gate.check(scope, request('www.example.test', 'passive'));
    expect(r.allowed).toBe(true);
    expect(dns.queries).toStrictEqual([]);
  });
});
