# Cordon

**Cordon** is a fail-closed security engagement platform for authorizing, executing, and auditing security tooling against explicit target scopes.

It is designed around a single core guarantee: **no security tool can connect to an out-of-scope target—even via DNS rebinding, URL parser differentials, unapproved scope changes, or direct socket bypasses—and every decision and connection attempt is recorded in a tamper-evident audit log.**

---

## Core Security Invariants

1. **Fail-Closed by Default**  
   Every layer—canonical JSON serialization, scope compilation/evaluation, DNS resolution, approval verification, audit logging, and the HTTP/CONNECT egress proxy—defaults to **deny** on missing rules, expired time windows, malformed inputs, timeouts, or persistence failures.

2. **Two-Person Scope Approval**  
   Scope versions are content-addressed (`sha256` over canonical JSON) and recorded in the audit log (`scope_version_created`). A scope version cannot be enforced until a *different* `user` actor appends a `scope_version_approved` record. Only the **most recent** valid approval is active, preventing accidental rollback to a more permissive scope.

3. **Anti-DNS-Rebinding via Hop-by-Hop Verification & IP Pinning**  
   - Hostname targets for active tools require DNS resolution (`RESOLUTION_REQUIRED`).
   - Every CNAME hop and every resolved A/AAAA IP must independently satisfy the compiled scope.
   - Once authorized, the host-side `ConnectionBroker` adds the exact `(ip, port)` pairs to a per-run `EgressProxy` allowlist.
   - `EgressProxy` disables Node's built-in DNS lookup (`EDNS_DISABLED`) and connects **only** to allowlisted IP literals, while `PinnedClient` preserves the original hostname for TLS SNI and HTTP `Host` headers.

4. **Tamper-Evident, Hash-Chained Audit Log**  
   Every engagement maintains an append-only, per-engagement SHA-256 hash chain (`seq`, `timestamp`, `prevHash`, `hash`). Records are hashed using deterministic canonical JSON (`scope-guard.audit.v1\n` + canonical JSON of all fields except `hash`). If an audit append fails, the guarded action is aborted.

5. **Scrubbed Execution & Kernel-Level Egress Isolation**  
   Tools run with a minimal, scrubbed environment (`buildSandboxEnv`) that strips host secrets and injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` and scoped broker credentials. Optional Linux network namespaces (`unshare`) and Docker `iptables` rules drop all non-proxy outbound traffic at the kernel level.

---

## Architecture & Data Flow

```mermaid
flowchart LR
    UI["apps/web<br/>Dashboard & API"] --> Runtime["runtime.ts<br/>Gate, AuditLog, Repos"]
    Runtime --> DB[("SQLite<br/>node:sqlite")]
    Runtime --> Gate["@scope-guard/gate<br/>createGate()"]
    Gate --> Scope["@scope-guard/scope<br/>compileScope() / evaluate()"]
    Gate --> DNS["DnsResolver<br/>CNAME + A/AAAA"]
    Gate --> Audit["@scope-guard/audit<br/>Hash-chained AuditLog"]

    UI -->|"POST /runs"| Runner["@scope-guard/runner<br/>executeRun()"]
    Runner --> Tools["@scope-guard/tools<br/>http-probe, http-head, port-check"]
    Tools -->|"1. authorize(target)"| Broker["ConnectionBroker<br/>(Host-side)"]
    Broker -->|"2. check()"| Gate
    Broker -->|"3. allowAll(ip, port)"| Proxy["@scope-guard/egress-proxy<br/>IP-only CONNECT/HTTP Proxy"]
    Tools -->|"4. request via pinned IP"| Proxy
    Proxy -->|"5. TCP to pinned IP"| Target(("Authorized Target"))
```

### Typical Run Lifecycle

1. **Create Engagement & Scope**: An operator (`alice`) creates an engagement (`draft`) and submits a `ScopeVersion` with `include`/`exclude` rules and a `[notBefore, notAfter)` validity window.
2. **Approve Scope**: A second user (`bob`) approves the scope version. The engagement transitions to `active`, and both `scope_version_approved` and `engagement_status_changed` are appended to the audit chain.
3. **Execute Run**: An operator triggers a tool run (`POST /api/engagements/[id]/runs`). `executeRun()` audits `run_started`, starts an ephemeral per-run `EgressProxy` (initially empty allowlist) and `BrokerServer`, and runs the tool.
4. **Authorize & Connect**: Before opening any socket, the tool calls `broker.authorize(target)` (or `ctx.client.request(...)`), which invokes `gate.check()`. If allowed and audited, the broker adds the resolved `(ip, port)` pairs to the proxy allowlist, and traffic flows through `EgressProxy` to the pinned IP.
5. **Teardown & Report**: `executeRun()` tears down the proxy and broker, audits `run_finished`, persists connection logs, and makes JSON/Markdown reports available with full audit chain verification.

---

## Monorepo Structure

ScopeGuard is organized as an npm workspaces monorepo (`apps/*` and `packages/*`) using TypeScript (`ES2022`, `ESNext`, `strict: true`).

### Packages (`packages/`)

| Package | Purpose | Key Files & Exports |
| :--- | :--- | :--- |
| **`@scope-guard/canonical`** | Deterministic, fail-closed JSON serialization and SHA-256 hashing so identical values always produce identical digests and non-JSON-safe types (`NaN`, `Infinity`, `bigint`, `Date`, `Map`, `Set`, sparse arrays, cycles, accessors) throw `CanonicalError`. | [`canonical-json.ts`](./packages/canonical/src/canonical-json.ts) (`canonicalJson`, `CanonicalError`), [`sha256.ts`](./packages/canonical/src/sha256.ts) (`sha256Hex`) |
| **`@scope-guard/schemas`** | Shared strict Zod schemas for API boundary validation across the control plane. | [`index.ts`](./packages/schemas/src/index.ts) (`CreateEngagementInput`, `CreateScopeVersionInput`, `ApproveScopeVersionInput`, `StartRunInput`) |
| **`@scope-guard/scope`** | Core scope compiler and evaluation engine. Normalizes domains (IDNA punycode, lowercase, trailing-dot strip), wildcards, IPv4/IPv6 (RFC 5952 + `bigint` masking), CIDRs, and URL prefixes; enforces time windows, tool classes (`passive`, `active-light`, `active-intrusive`), ports, protocols, and hop-by-hop DNS/CNAME rules. See [`packages/scope/README.md`](./packages/scope/README.md). | [`compile.ts`](./packages/scope/src/compile.ts) (`compileScope`), [`parse-target.ts`](./packages/scope/src/parse-target.ts) (`parseTarget`), [`evaluate.ts`](./packages/scope/src/evaluate.ts) (`evaluate`), [`hash.ts`](./packages/scope/src/hash.ts) (`computeScopeHash`) |
| **`@scope-guard/audit`** | Append-only, per-engagement hash-chained audit log. Assigns `seq` (starting at `0` with `GENESIS_PREV_HASH`), monotonic `timestamp`, `prevHash`, and `hash`. Supports chain verification (`verifyChain`), conflict retries (`SequenceConflictError`), and display-only redaction (`redactRecord`). | [`log.ts`](./packages/audit/src/log.ts) (`createAuditLog`), [`chain.ts`](./packages/audit/src/chain.ts) (`verifyChain`, `buildRecord`, `computeRecordHash`), [`events.ts`](./packages/audit/src/events.ts), [`redact.ts`](./packages/audit/src/redact.ts), [`testing.ts`](./packages/audit/src/testing.ts) (`createMemoryStore`) |
| **`@scope-guard/gate`** | Single authorization decision point (`gate.check()`). Validates requests, verifies the scope belongs to the engagement and matches `latestApprovedHash` (via `createAuditApprovals`), resolves DNS for active hostname targets (`createDnsResolver` using `node:dns/promises`), evaluates scope rules, and writes the `decision` audit record before returning `allowed: true`. | [`gate.ts`](./packages/gate/src/gate.ts) (`createGate`, `INVALID_TARGET_HOST`), [`approvals.ts`](./packages/gate/src/approvals.ts) (`createAuditApprovals`), [`dns-resolver.ts`](./packages/gate/src/dns-resolver.ts) (`createDnsResolver`, `createDnsBackend`) |
| **`@scope-guard/egress-proxy`** | Per-run HTTP & `CONNECT` proxy bound to `127.0.0.1` (ephemeral port). Rejects any non-IP target (`NON_IP_TARGET`) and any `(ip, port)` not in its `EgressAllowlist` (`NOT_IN_ALLOWLIST`). Uses `noDnsLookup` to prevent Node from ever resolving hostnames. Logs every connection attempt. | [`proxy.ts`](./packages/egress-proxy/src/proxy.ts) (`createEgressProxy`, `startEgressProxy`), [`allowlist.ts`](./packages/egress-proxy/src/allowlist.ts) (`EgressAllowlist`, `parseConnectTarget`, `parseHttpProxyTarget`) |
| **`@scope-guard/runner`** | Run orchestrator and sandbox bridge. `executeRun()` manages the audit lifecycle, ephemeral proxy, and `BrokerServer` (HTTP over TCP or Unix socket with bearer token). `createConnectionBroker` gates every connection through `Gate` and updates the proxy allowlist. `createPinnedClient` performs HTTP/HTTPS requests over `CONNECT` tunnels to pinned IPs with correct TLS SNI/`Host` headers. | [`run.ts`](./packages/runner/src/run.ts) (`executeRun`), [`broker.ts`](./packages/runner/src/broker.ts) (`createConnectionBroker`, `startBrokerServer`, `createBrokerClient`), [`pinned-client.ts`](./packages/runner/src/pinned-client.ts) (`createPinnedClient`, `ConnectionDeniedError`), [`sandbox.ts`](./packages/runner/src/sandbox.ts) (`buildSandboxEnv`, `spawnSandboxedProcess`, `createNetnsWrapCommand`) |
| **`@scope-guard/tools`** | Built-in `active-light` security tools executed inside `executeRun` via `RunCallbackContext`. | [`registry.ts`](./packages/tools/src/registry.ts) (`httpProbeTool`, `httpHeadTool`, `portCheckTool`, `getTool`, `listTools`) |
| **`@scope-guard/db`** | SQLite persistence layer built on Node's built-in `node:sqlite` (`DatabaseSync`). Provides `createSqliteAuditStore` and repositories for engagements, scope versions, runs, and connection logs. | [`client.ts`](./packages/db/src/client.ts) (`openDatabase`), [`audit-store.ts`](./packages/db/src/audit-store.ts), [`repositories.ts`](./packages/db/src/repositories.ts) (`createEngagementRepo`, `createScopeVersionRepo`, `createRunRepo`) |
| **`@scope-guard/report`** | Generates engagement summary reports by verifying the full audit chain and aggregating decision counts, run statuses, and connection logs. Outputs structured JSON or formatted Markdown. | [`report.ts`](./packages/report/src/report.ts) (`generateEngagementReport`, `formatReportMarkdown`) |

### Built-in Tools (`@scope-guard/tools`)

| Tool ID | Tool Class | Behavior |
| :--- | :--- | :--- |
| `http-probe` | `active-light` | Sends an HTTP/HTTPS `GET` via `ctx.client.request()` (pinned IP + `CONNECT` tunnel) and returns status, headers, timing, and a bounded (`1024` byte) body preview. |
| `http-head` | `active-light` | Sends an HTTP/HTTPS `HEAD` via `ctx.client.request()` to inspect response status and headers without a body. |
| `port-check` | `active-light` | Calls `ctx.broker.authorize(target)` and opens an HTTP `CONNECT` tunnel through `ctx.proxyUrl` to the first pinned IP to verify TCP reachability. |

---

## Web Control Plane (`apps/web`)

`apps/web` is a Next.js 16 (App Router, React 19, Tailwind CSS v4) dashboard and REST API.

### UI (`ScopeGuardDashboard.tsx`)

- **Actor Switcher**: Toggle between `alice` and `bob` in the UI to test two-person scope creation and approval workflows.
- **Tabs**:
  - `scope`: Create draft scope versions (`domain`, `wildcard`, `ip`, `cidr` rules with `include`/`exclude` effects) and approve pending versions as a second user.
  - `run`: Select a tool (`http-probe`, `http-head`, `port-check`), enter a target, execute a gated run, and inspect run output + per-connection proxy logs.
  - `audit`: Inspect the full hash-chained audit trail and live `verifyChain()` status.
  - `report`: View aggregated engagement metrics and download the Markdown report (`?format=markdown`).

### REST API Routes

All routes are served under [`apps/web/app/api/engagements/`](./apps/web/app/api/engagements/):

| Method & Path | Handler | Description |
| :--- | :--- | :--- |
| `GET /api/engagements` | [`engagements/route.ts`](./apps/web/app/api/engagements/route.ts) | List all engagements. |
| `POST /api/engagements` | [`engagements/route.ts`](./apps/web/app/api/engagements/route.ts) | Create a new engagement in `draft` status (`CreateEngagementInput`). |
| `GET /api/engagements/[id]` | [`engagements/[id]/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/route.ts) | Fetch engagement details, scope versions (with approval status), audit records, `verifyChain` result, runs, and connection logs. |
| `POST /api/engagements/[id]/scopes` | [`scopes/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/scopes/route.ts) | Hash, compile, persist, and audit (`scope_version_created`) a new `ScopeVersion`. |
| `POST /api/engagements/[id]/scopes/[scopeId]/approve` | [`approve/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/scopes/%5BscopeId%5D/approve/route.ts) | Enforce two-person approval (returns `403` if approver equals creator), append `scope_version_approved`, and transition `draft` engagements to `active`. |
| `POST /api/engagements/[id]/runs` | [`runs/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/runs/route.ts) | Validate target & tool requirements, load the latest approved scope, execute `executeRun()`, and persist run & connection logs. |
| `GET /api/engagements/[id]/report` | [`report/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/report/route.ts) | Return the verified `EngagementReport` as JSON, or as a downloadable `.md` attachment with `?format=markdown`. |

---

## Persistence Schema (`@scope-guard/db`)

`openDatabase()` initializes 5 tables in SQLite (`node:sqlite`):

- `engagements`: `id`, `name`, `description`, `status` (`draft` | `active` | `paused` | `closed`), timestamps, `created_by_json`.
- `scope_versions`: `id`, `engagement_id`, `hash`, `version_json`, `created_at`, `created_by_json`.
- `audit_records`: `(engagement_id, seq)` primary key, `timestamp`, `prev_hash`, `hash`, `type`, `record_json`.
- `runs`: `id`, `engagement_id`, `tool`, `tool_class`, `target`, `scope_version_id`, `scope_version_hash`, `status`, `exit_code`, `started_at`, `finished_at`, `output_text`.
- `connection_logs`: `id`, `run_id`, `seq`, `timestamp`, `protocol`, `method`, `raw_target`, `ip`, `port`, `host_header`, `allowed`, `reason`, `status_code`, `error`.

By default, `apps/web` stores the database at `.data/scope-guard.db` (configurable via `SCOPE_GUARD_DB_PATH`).

---

## OS & Container Isolation (`infra/`)

See [`infra/README.md`](./infra/README.md) for isolation primitives that make proxy/broker enforcement binding at the kernel level:

> **Experimental Notice (`kind: 'process'`):** Unisolated `kind: 'process'` sandboxing (without Linux `netns` / `iptables` / `ip6tables` container isolation) is **experimental** and relies on cooperative proxy environment variables. Additionally, `(ip, port)` egress allowlists enforce IP and port boundaries only—they do not enforce HTTP path or virtual-host (`Host` header) boundaries at the proxy layer.

- [`infra/sandbox/net-isolate.sh`](./infra/sandbox/net-isolate.sh): Wraps a command in `unshare --user --map-root-user --net`, removing all external network interfaces and routes. Pair with a Unix domain socket for broker/proxy IPC.
- [`infra/docker/runner.Dockerfile`](./infra/docker/runner.Dockerfile): Minimal `node:26-slim` non-root (`runner`) container image with `iptables`, `iproute2`, and `util-linux` for `--network=none` or firewall-enforced sandboxes.
- [`infra/docker/egress-iptables.sh`](./infra/docker/egress-iptables.sh): Default-deny `OUTPUT` `iptables` policy allowing only established/related packets and loopback TCP to `SCOPE_GUARD_PROXY_PORT` (default `8080`) and `SCOPE_GUARD_BROKER_PORT` (default `8081`), rejecting everything else with `icmp-port-unreachable`.

---

## Development & Verification

### Prerequisites

- **Node.js 26+** (required for built-in `node:sqlite` and aligned with `runner.Dockerfile` `node:26-slim`; verified on Node `v26.13.0`)
- **npm** (workspaces)

### Install & Run the Web Dashboard

```bash
npm install
npm run dev -w apps/web
```

Optional environment variables for `apps/web`:
- `SCOPE_GUARD_DB_PATH`: Path to the SQLite database file (defaults to `.data/scope-guard.db`, or `:memory:` for ephemeral runs).

### Running Tests & Typechecks

All packages use TypeScript (`tsc --noEmit`) and Vitest (`vitest run`):

```bash
# Typecheck all workspaces
npm run typecheck --workspaces --if-present

# Run all package test suites
npm run test --workspaces --if-present
```

To target a single package (e.g. `scope`, `audit`, `gate`, `egress-proxy`, `runner`, `tools`, `db`, `report`, `canonical`):

```bash
npm run test -w packages/scope
npm run typecheck -w packages/gate
```

To lint or build the Next.js app:

```bash
npm run lint -w apps/web
npm run build -w apps/web
```
