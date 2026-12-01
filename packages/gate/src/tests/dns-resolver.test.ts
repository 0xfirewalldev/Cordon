import { describe, expect, it } from 'vitest';
import { createDnsBackend, createDnsResolver } from '../dns-resolver';
import type { DnsBackend } from '../dns-resolver';

const noData = () =>
  Object.assign(new Error('queryA ENODATA secret-host.internal'), {
    code: 'ENODATA',
  });
const notFound = () =>
  Object.assign(new Error('queryA ENOTFOUND'), { code: 'ENOTFOUND' });
const servfail = () =>
  Object.assign(new Error('querySrv ESERVFAIL secret-host.internal'), {
    code: 'ESERVFAIL',
  });
const timeout = () =>
  Object.assign(new Error('ETIMEOUT'), { code: 'ETIMEOUT' });

type Records = Record<
  string,
  { cname?: string | string[]; a?: string[]; aaaa?: string[] }
>;
type Failures = Partial<
  Record<string, Partial<Record<'cname' | 'a' | 'aaaa', () => Error>>>
>;

function fake(records: Records, failures: Failures = {}) {
  const calls: string[] = [];
  const lookup =
    (kind: 'cname' | 'a' | 'aaaa') =>
    async (host: string): Promise<string[]> => {
      calls.push(`${kind}:${host}`);
      const failure = failures[host]?.[kind];
      if (failure !== undefined) throw failure();
      const entry = records[host];
      if (entry === undefined) throw notFound();
      const value = entry[kind];
      if (value === undefined) throw noData();
      return Array.isArray(value) ? value : [value];
    };
  const backend: DnsBackend = {
    resolveCname: lookup('cname'),
    resolve4: lookup('a'),
    resolve6: lookup('aaaa'),
  };
  return { backend, calls };
}

const resolve = (records: Records, host: string, failures: Failures = {}) =>
  createDnsResolver({ backend: fake(records, failures).backend }).resolve(host);

describe('createDnsResolver: answers', () => {
  it('returns IPv4 and IPv6 addresses with an empty CNAME list', async () => {
    expect(
      await resolve(
        { 'a.test': { a: ['192.0.2.1'], aaaa: ['2001:db8::1'] } },
        'a.test'
      )
    ).toStrictEqual({
      ips: ['192.0.2.1', '2001:db8::1'],
      cnames: [],
    });
  });

  it('works with IPv4 only and with IPv6 only', async () => {
    expect(
      (await resolve({ 'a.test': { a: ['192.0.2.1'] } }, 'a.test')).ips
    ).toStrictEqual(['192.0.2.1']);
    expect(
      (await resolve({ 'a.test': { aaaa: ['2001:db8::1'] } }, 'a.test')).ips
    ).toStrictEqual(['2001:db8::1']);
  });

  it('collects the CNAME chain in order and takes the addresses from its end', async () => {
    const { backend, calls } = fake({
      'www.test': { cname: 'mid.test' },
      'mid.test': { cname: 'cdn.test' },
      'cdn.test': { a: ['192.0.2.9'] },
    });
    const result = await createDnsResolver({ backend }).resolve('www.test');
    expect(result).toStrictEqual({
      ips: ['192.0.2.9'],
      cnames: ['mid.test', 'cdn.test'],
    });
    expect(calls).toContain('a:cdn.test');
    expect(calls).not.toContain('a:www.test');
  });

  it('removes duplicate addresses', async () => {
    const r = await resolve(
      { 'a.test': { a: ['192.0.2.1', '192.0.2.1'], aaaa: [] } },
      'a.test'
    );
    expect(r.ips).toStrictEqual(['192.0.2.1']);
  });

  it('returns no addresses for a name that does not exist or has no records', async () => {
    expect(await resolve({}, 'missing.test')).toStrictEqual({
      ips: [],
      cnames: [],
    });
    expect(await resolve({ 'a.test': {} }, 'a.test')).toStrictEqual({
      ips: [],
      cnames: [],
    });
  });

  it('returns the chain and no addresses for a dangling CNAME', async () => {
    expect(
      await resolve({ 'www.test': { cname: 'gone.test' } }, 'www.test')
    ).toStrictEqual({
      ips: [],
      cnames: ['gone.test'],
    });
  });

  it('is case-insensitive and accepts a trailing dot from the server', async () => {
    const records = {
      'www.test': { cname: 'CDN.Test.' },
      'cdn.test': { a: ['192.0.2.9'] },
    };
    expect(await resolve(records, 'WWW.test')).toStrictEqual({
      ips: ['192.0.2.9'],
      cnames: ['cdn.test'],
    });
  });

  it('does not truncate a large answer', async () => {
    const many = Array.from({ length: 100 }, (_, i) => `192.0.2.${i}`);
    expect(
      (await resolve({ 'a.test': { a: many } }, 'a.test')).ips
    ).toHaveLength(100);
  });
});

describe('createDnsResolver: fails closed', () => {
  it('throws when AAAA fails even though A succeeded', async () => {
    await expect(
      resolve({ 'a.test': { a: ['192.0.2.1'] } }, 'a.test', {
        'a.test': { aaaa: servfail },
      })
    ).rejects.toThrow(/ESERVFAIL/);
  });

  it('throws when A fails even though AAAA succeeded', async () => {
    await expect(
      resolve({ 'a.test': { aaaa: ['2001:db8::1'] } }, 'a.test', {
        'a.test': { a: timeout },
      })
    ).rejects.toThrow(/ETIMEOUT/);
  });

  it('throws when a CNAME query fails', async () => {
    await expect(
      resolve({ 'a.test': { a: ['192.0.2.1'] } }, 'a.test', {
        'a.test': { cname: servfail },
      })
    ).rejects.toThrow(/ESERVFAIL/);
  });

  it('throws on a CNAME loop, including a loop back to the start', async () => {
    await expect(
      resolve(
        { 'a.test': { cname: 'b.test' }, 'b.test': { cname: 'a.test' } },
        'a.test'
      )
    ).rejects.toThrow(/loop/);
    await expect(
      resolve({ 'a.test': { cname: 'a.test' } }, 'a.test')
    ).rejects.toThrow(/loop/);
  });

  it('throws on a chain longer than 16 and accepts exactly 16', async () => {
    const chain = (n: number): Records => {
      const records: Records = {};
      for (let i = 0; i < n; i++)
        records[`h${i}.test`] = { cname: `h${i + 1}.test` };
      records[`h${n}.test`] = { a: ['192.0.2.1'] };
      return records;
    };
    expect((await resolve(chain(16), 'h0.test')).cnames).toHaveLength(16);
    await expect(resolve(chain(17), 'h0.test')).rejects.toThrow(/too long/);
  });

  it('throws on several CNAME records for one name', async () => {
    await expect(
      resolve({ 'a.test': { cname: ['b.test', 'c.test'] } }, 'a.test')
    ).rejects.toThrow(/multiple/);
  });

  it.each([
    ['empty', ''],
    ['too long', 'a'.repeat(254)],
    ['not a string', 42 as unknown as string],
  ])('throws on an invalid host (%s)', async (_label, host) => {
    await expect(resolve({}, host)).rejects.toThrow(/Invalid host/);
  });

  it('errors carry a fixed message and the code, never the host or backend text', async () => {
    const error = await resolve(
      { 'secret-host.internal': { a: ['192.0.2.1'] } },
      'secret-host.internal',
      {
        'secret-host.internal': { aaaa: servfail },
      }
    ).catch((e: Error) => e);
    expect((error as Error).message).toBe('DNS lookup failed: ESERVFAIL');
  });

  it('ignores an unrecognized error code in the message', async () => {
    const weird = () => Object.assign(new Error('x'), { code: 'not a code!' });
    const error = await resolve({}, 'a.test', {
      'a.test': { cname: weird },
    }).catch((e: Error) => e);
    expect((error as Error).message).toBe('DNS lookup failed');
  });
});

describe('createDnsBackend: configuration', () => {
  it.each([0, -1, 1.5, Number.NaN])('rejects timeoutMs %s', timeoutMs => {
    expect(() => createDnsBackend({ timeoutMs })).toThrow(RangeError);
  });

  it('rejects an empty server list and a malformed server address', () => {
    expect(() => createDnsBackend({ servers: [] })).toThrow(RangeError);
    expect(() => createDnsBackend({ servers: ['not an address'] })).toThrow();
  });

  it('accepts addresses with and without a port', () => {
    expect(() =>
      createDnsBackend({
        servers: ['192.0.2.53', '192.0.2.54:5353', '2001:db8::53'],
      })
    ).not.toThrow();
  });
});
