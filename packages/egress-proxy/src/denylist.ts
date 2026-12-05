import { parseCidr, parseIp, type ParsedCidr } from '@scope-guard/scope';

interface DeniedRange {
  readonly label: string;
  readonly cidr: ParsedCidr;
}

const DEFAULT_DENIED_CIDR_SPECS: ReadonlyArray<readonly [string, string]> = [
  ['LOOPBACK_V4', '127.0.0.0/8'],
  ['LOOPBACK_V6', '::1/128'],
  ['LINK_LOCAL_V4', '169.254.0.0/16'],
  ['LINK_LOCAL_V6', 'fe80::/10'],
  ['RFC1918_10_V4', '10.0.0.0/8'],
  ['RFC1918_172_V4', '172.16.0.0/12'],
  ['RFC1918_192_V4', '192.168.0.0/16'],
  ['CGNAT_SHARED_V4', '100.64.0.0/10'],
  ['ULA_V6', 'fc00::/7'],
  ['SIXTOFOUR_V6', '2002::/16'],
  ['TEREDO_V6', '2001::/32'],
  ['MULTICAST_V4', '224.0.0.0/4'],
  ['MULTICAST_V6', 'ff00::/8'],
  ['RESERVED_V4', '240.0.0.0/4'],
  ['IETF_PROTOCOL_V4', '192.0.0.0/24'],
  ['AZURE_WIRESERVER_V4', '168.63.129.16/32'],
  ['NAT64_WELL_KNOWN', '64:ff9b::/96'],
  ['NAT64_LOCAL', '64:ff9b:1::/48'],
  ['UNSPECIFIED_V4', '0.0.0.0/8'],
  ['UNSPECIFIED_V6', '::/128'],
];

const DEFAULT_DENIED_RANGES: readonly DeniedRange[] =
  DEFAULT_DENIED_CIDR_SPECS.map(([label, raw]) => {
    const parsed = parseCidr(raw);
    if (parsed === null) {
      throw new Error(`Invalid built-in denylist CIDR: ${raw}`);
    }
    return { label, cidr: parsed };
  });

function matchesCidr(ipValue: bigint, cidr: ParsedCidr): boolean {
  const bits = cidr.version === 4 ? 32 : 128;
  const shift = BigInt(bits - cidr.prefix);
  return ipValue >> shift === cidr.network >> shift;
}

export function checkDefaultIpDenylist(ip: string): string | null {
  const parsed = parseIp(ip);
  if (parsed === null) {
    return 'INVALID_IP';
  }
  for (const entry of DEFAULT_DENIED_RANGES) {
    if (
      entry.cidr.version === parsed.version &&
      matchesCidr(parsed.value, entry.cidr)
    ) {
      return entry.label;
    }
  }
  return null;
}
