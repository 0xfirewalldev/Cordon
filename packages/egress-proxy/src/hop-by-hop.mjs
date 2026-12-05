/**
 * RFC 9110 §7.6.1: these describe one connection and are never forwarded.
 * `proxy-connection` is not in the RFC, but some clients send it anyway.
 */
export const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/**
 * The headers that survive a hop: everything except the hop-by-hop ones and
 * any that `Connection` nominates.
 */
export function endToEndHeaders(headers) {
  const strip = new Set(HOP_BY_HOP_HEADERS);
  for (const token of String(headers.connection ?? '').split(',')) {
    const name = token.trim().toLowerCase();
    if (name) strip.add(name);
  }
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    if (strip.has(key.toLowerCase())) continue;
    out[key] = value;
  }
  return out;
}
