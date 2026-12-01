import { describe, expect, it } from 'vitest';
import {
  EgressAllowlist,
  parseConnectTarget,
  parseHttpProxyTarget,
  parseIpPort,
  parsePort,
} from '../allowlist';

describe('parsePort', () => {
  it('accepts valid integer and string ports', () => {
    expect(parsePort(1)).toBe(1);
    expect(parsePort(80)).toBe(80);
    expect(parsePort(443)).toBe(443);
    expect(parsePort(65535)).toBe(65535);
    expect(parsePort('1')).toBe(1);
    expect(parsePort('8080')).toBe(8080);
    expect(parsePort('65535')).toBe(65535);
  });

  it('rejects out-of-range, leading-zero, and non-numeric ports', () => {
    for (const bad of [0, -1, 65536, 1.5, NaN, '0', '080', '+80', '80a', '']) {
      expect(parsePort(bad)).toBeNull();
    }
  });
});

describe('parseIpPort', () => {
  it('parses IPv4, bracketed IPv6, IPv4-mapped IPv6, and object forms', () => {
    expect(parseIpPort('93.184.216.34:443')).toEqual({
      ip: '93.184.216.34',
      port: 443,
    });
    expect(parseIpPort('[2001:0db8:0000:0000::1]:8443')).toEqual({
      ip: '2001:db8::1',
      port: 8443,
    });
    expect(parseIpPort('[::ffff:127.0.0.1]:80')).toEqual({
      ip: '127.0.0.1',
      port: 80,
    });
    expect(parseIpPort({ ip: '2001:0db8::1', port: 443 })).toEqual({
      ip: '2001:db8::1',
      port: 443,
    });
  });

  it('rejects hostnames, unbracketed IPv6, userinfo, and malformed strings', () => {
    for (const bad of [
      'example.com:443',
      '127.0.0.1',
      '::1:443',
      'user@127.0.0.1:443',
      '127.0.0.1:443/path',
      '0177.0.0.1:80',
      '[::1]',
      '',
    ]) {
      expect(parseIpPort(bad)).toBeNull();
    }
  });
});

describe('parseConnectTarget', () => {
  it('accepts IPv4 and bracketed IPv6 with explicit port', () => {
    expect(parseConnectTarget('127.0.0.1:443')).toEqual({
      ok: true,
      ip: '127.0.0.1',
      port: 443,
      family: 4,
    });
    expect(parseConnectTarget('[::1]:8443')).toEqual({
      ok: true,
      ip: '::1',
      port: 8443,
      family: 6,
    });
  });

  it('rejects hostnames with NON_IP_TARGET', () => {
    expect(parseConnectTarget('example.com:443')).toEqual({
      ok: false,
      reason: 'NON_IP_TARGET',
    });
  });

  it('rejects malformed authorities with INVALID_TARGET', () => {
    for (const bad of [
      '',
      '127.0.0.1',
      'user@127.0.0.1:443',
      '127.0.0.1:443/foo',
      '127.0.0.1:0',
      '127.0.0.1:99999',
    ]) {
      expect(parseConnectTarget(bad)).toEqual({
        ok: false,
        reason: 'INVALID_TARGET',
      });
    }
  });
});

describe('parseHttpProxyTarget', () => {
  it('parses absolute-form http URLs with IP literals and defaults port to 80', () => {
    expect(parseHttpProxyTarget('http://127.0.0.1/api?v=1')).toEqual({
      ok: true,
      ip: '127.0.0.1',
      port: 80,
      family: 4,
      path: '/api?v=1',
    });
    expect(parseHttpProxyTarget('http://[::1]:8080/test')).toEqual({
      ok: true,
      ip: '::1',
      port: 8080,
      family: 6,
      path: '/test',
    });
  });

  it('rejects hostnames, non-http schemes, relative paths, and userinfo', () => {
    expect(parseHttpProxyTarget('http://example.com/')).toEqual({
      ok: false,
      reason: 'NON_IP_TARGET',
    });
    expect(parseHttpProxyTarget('https://127.0.0.1/')).toEqual({
      ok: false,
      reason: 'UNSUPPORTED_PROTOCOL',
    });
    expect(parseHttpProxyTarget('/relative/path')).toEqual({
      ok: false,
      reason: 'INVALID_TARGET',
    });
    expect(parseHttpProxyTarget('http://user:pass@127.0.0.1/')).toEqual({
      ok: false,
      reason: 'INVALID_TARGET',
    });
  });
});

describe('EgressAllowlist', () => {
  it('normalizes entries and matches canonically', () => {
    const list = new EgressAllowlist(
      ['[2001:0db8::1]:443', '::ffff:127.0.0.1:8080'].map(s =>
        s.startsWith('::ffff') ? `[::ffff:127.0.0.1]:8080` : s
      )
    );

    expect(list.has('2001:db8::1', 443)).toBe(true);
    expect(list.has('127.0.0.1', 8080)).toBe(true);
    expect(list.has('127.0.0.1', 80)).toBe(false);
    expect(list.size).toBe(2);
  });

  it('supports add and replace and throws on invalid entries', () => {
    const list = new EgressAllowlist();
    expect(list.size).toBe(0);
    list.add('10.0.0.1:80');
    expect(list.has('10.0.0.1', 80)).toBe(true);

    list.replace([{ ip: '10.0.0.2', port: 443 }]);
    expect(list.has('10.0.0.1', 80)).toBe(false);
    expect(list.has('10.0.0.2', 443)).toBe(true);

    expect(() => list.add('example.com:443')).toThrow(RangeError);
  });
});
