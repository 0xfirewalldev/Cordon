export { createGate, INVALID_TARGET_HOST } from './gate';
export type {
  Gate,
  GateDeps,
  GateDenial,
  GateRequest,
  GateResult,
  Resolver,
} from './gate';
export { createAuditApprovals } from './approvals';
export type { ScopeApprovals } from './approvals';
export { createDnsBackend, createDnsResolver } from './dns-resolver';
export type {
  DnsAnswer,
  DnsBackend,
  DnsResolverOptions,
} from './dns-resolver';
