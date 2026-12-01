import { Resolver as NodeResolver } from 'node:dns/promises';

/** The three DNS queries the resolver needs. Injectable so tests need no network. */
export interface DnsBackend {
  resolveCname(host: string): Promise<string[]>;
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
}

/** What the gate's Resolver interface expects back. */
export type DnsAnswer = { readonly ips: string[]; readonly cnames: string[] };

export type DnsResolverOptions = {
  /** Defaults to node:dns with the options below. */
  readonly backend?: DnsBackend;
  /**
   * Resolver addresses to ask ("203.0.113.53" or "203.0.113.53:5353"), instead
   * of the machine's. Pin these to the same resolvers the egress proxy uses.
   */
  readonly servers?: readonly string[];
  /** Per-query timeout in milliseconds. Defaults to 2000. */
  readonly timeoutMs?: number;
};

const DEFAULT_TIMEOUT_MS = 2000;
/** Same bound the gate enforces on a resolution's CNAME list. */
const MAX_CNAME_HOPS = 16;
const MAX_HOST_LENGTH = 253;

/** The only two codes that mean "this name has no record of that type". */
const NO_RECORDS = new Set(['ENODATA', 'ENOTFOUND']);

function errorCode(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null || !('code' in error))
    return undefined;
  const code = (error as { code?: unknown }).code;
  return typeof code === 'string' && /^[A-Z_]{1,32}$/.test(code)
    ? code
    : undefined;
}

const isNoRecords = (error: unknown): boolean => {
  const code = errorCode(error);
  return code !== undefined && NO_RECORDS.has(code);
};

/** Fixed message plus the short error code. Never the underlying message or the host. */
const lookupFailed = (error: unknown): Error => {
  const code = errorCode(error);
  return new Error(
    code === undefined ? 'DNS lookup failed' : `DNS lookup failed: ${code}`
  );
};

/** DNS names are case-insensitive, and servers may return a trailing dot. */
function canonical(name: string): string {
  const lower = name.toLowerCase();
  return lower.endsWith('.') ? lower.slice(0, -1) : lower;
}

/** The node:dns backend (c-ares), which, unlike dns.lookup, exposes CNAME records. */
export function createDnsBackend(
  options: Pick<DnsResolverOptions, 'servers' | 'timeoutMs'> = {}
): DnsBackend {
  const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeout) || timeout <= 0) {
    throw new RangeError('timeoutMs must be a positive integer');
  }
  const resolver = new NodeResolver({ timeout, tries: 2 });
  if (options.servers !== undefined) {
    if (options.servers.length === 0)
      throw new RangeError('servers must not be empty');
    resolver.setServers([...options.servers]); // throws on a malformed address
  }
  return {
    resolveCname: host => resolver.resolveCname(host),
    resolve4: host => resolver.resolve4(host),
    resolve6: host => resolver.resolve6(host),
  };
}

/**
 * Resolves a hostname the way the gate needs it: the CNAME chain, then the IPv4
 * and IPv6 addresses of the name the chain ends on.
 *
 * - Every CNAME hop is returned, in order, so each one can be checked against scope.
 * - Fails closed. "No records" (ENODATA / ENOTFOUND) is an answer; anything else
 *   (SERVFAIL, REFUSED, timeout) throws. A failed AAAA lookup in particular must
 *   not be read as "no IPv6 address", or an out-of-scope address could hide behind it.
 * - Returns an empty `ips` when the name resolves to nothing. The gate then denies
 *   active tools with RESOLUTION_REQUIRED.
 * - A CNAME loop, a chain longer than 16, or a name with several CNAME records
 *   throws, as DNS does not allow those.
 * - Never truncates: more than 64 addresses is returned whole, so the gate can
 *   reject it rather than check only some of them.
 * - Thrown errors carry a fixed message and a short code, never the host or the
 *   underlying text.
 *
 * Call it only with a normalized hostname (the gate guarantees this).
 */
export function createDnsResolver(options: DnsResolverOptions = {}): {
  resolve(host: string): Promise<DnsAnswer>;
} {
  const backend = options.backend ?? createDnsBackend(options);

  return {
    async resolve(host: string): Promise<DnsAnswer> {
      if (
        typeof host !== 'string' ||
        host.length === 0 ||
        host.length > MAX_HOST_LENGTH
      ) {
        throw new Error('Invalid host');
      }

      const start = canonical(host);
      const cnames: string[] = [];
      const seen = new Set<string>([start]);
      let current = start;

      for (;;) {
        let targets: string[];
        try {
          targets = await backend.resolveCname(current);
        } catch (error) {
          if (isNoRecords(error)) break;
          throw lookupFailed(error);
        }
        if (targets.length === 0) break;
        if (targets.length > 1)
          throw new Error('DNS lookup failed: multiple CNAME records');

        const next = canonical(targets[0]!);
        if (seen.has(next)) throw new Error('DNS lookup failed: CNAME loop');
        if (cnames.length >= MAX_CNAME_HOPS)
          throw new Error('DNS lookup failed: CNAME chain too long');
        seen.add(next);
        cnames.push(next);
        current = next;
      }

      const settled = await Promise.allSettled([
        backend.resolve4(current),
        backend.resolve6(current),
      ]);
      const ips = new Set<string>();
      for (const result of settled) {
        if (result.status === 'fulfilled') {
          for (const ip of result.value) ips.add(ip);
        } else if (!isNoRecords(result.reason)) {
          throw lookupFailed(result.reason);
        }
      }

      return { ips: [...ips], cnames };
    },
  };
}
