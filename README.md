# Cordon

[![License: MIT](https://img.shields.io/badge/License-MIT-c9f75a?style=flat-square)](LICENSE)
[![CI](https://github.com/0xfirewalldev/Cordon/actions/workflows/ci.yml/badge.svg)](https://github.com/0xfirewalldev/Cordon/actions/workflows/ci.yml)

**Cordon** is a fail-closed security engagement platform for authorizing, executing, and auditing security tooling against explicit target scopes.

It is designed around a single core guarantee: **no security tool can connect to an out-of-scope target—even via DNS rebinding, URL parser differentials, unapproved scope changes, or direct socket bypasses—and every decision and connection attempt is recorded in a tamper-evident audit log.**

![Cordon web dashboard](docs/screenshots/dashboard.webp)

*Cordon web dashboard: scope version approval for an engagement, audit chain status, and the scope tab.*

![Cordon audit tab](docs/screenshots/audit.webp)

*Audit tab: the egress proxy connection log (one denied request and one allowed request) and the hash-chained audit records.*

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

Cordon is organized as an npm workspaces monorepo (`apps/*` and `packages/*`) using TypeScript (`ES2022`, `ESNext`, `strict: true`).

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

### UI (`CordonDashboard.tsx`)

- **Operator Authentication**: Sign in with a Bearer token (`SCOPE_GUARD_TOKENS` or signed `sg1.*` session token) exchanged for an `HttpOnly`, `SameSite=Strict` `sg_session` cookie via `POST /api/auth/session`.
  - Failed authentications are rate limited per client: 30 per fixed 60-second window, counted before any credential is checked, then `429`. Because the window is fixed rather than sliding, a client that keeps failing across a window boundary can make up to about 60 attempts in a short span (30 at the end of one window, 30 at the start of the next). Behind a proxy the client is the address that proxy wrote into `X-Forwarded-For` (see `SCOPE_GUARD_TRUSTED_PROXY_HOPS`).
- **Tabs**:
  - `scope`: Build multi-rule scope versions (`include`/`exclude` with `domain`, `wildcard`, `ip`, `cidr` and configurable validity window) and approve pending versions under two-person enforcement.
  - `run`: Select a tool (`http-probe`, `http-head`, `port-check`), enter a target, execute a gated run, and inspect formatted output.
  - `members`: View engagement members and assign `lead`, `approver`, or `tester` roles.
  - `audit`: Inspect the Egress Proxy connection log and expandable hash-chained audit records with live `verifyChain()` status.
  - `report`: View summary metrics, preview the Markdown report inline, and download it (`?format=markdown`).

### REST API Routes

All routes require authentication (except `DELETE /api/auth/session`), `Host`/`Origin` allowlist validation, and `Content-Type: application/json` on state-changing requests:

| Method & Path | Handler | Description |
| :--- | :--- | :--- |
| `GET/POST/DELETE /api/auth/session` | [`session/route.ts`](./apps/web/app/api/auth/session/route.ts) | Inspect current actor, exchange Bearer token for `sg_session` cookie (max 24h lifetime), or revoke/clear session. |
| `GET /api/engagements` | [`engagements/route.ts`](./apps/web/app/api/engagements/route.ts) | List engagements where the authenticated actor holds a role. |
| `POST /api/engagements` | [`engagements/route.ts`](./apps/web/app/api/engagements/route.ts) | Create a new engagement in `draft` status (`CreateEngagementInput`) and assign creator as `lead`. |
| `GET/PATCH /api/engagements/[id]` | [`engagements/[id]/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/route.ts) | Fetch engagement details, roles, members, scopes, audit records, runs, and logs; `PATCH` transitions status (`active`/`paused`/`closed`) for `lead`. |
| `GET/POST/DELETE /api/engagements/[id]/members` | [`members/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/members/route.ts) | List members, assign roles (`lead`/`approver`/`tester`), or revoke roles (audited via `engagement_member_changed`). |
| `POST /api/engagements/[id]/scopes` | [`scopes/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/scopes/route.ts) | Audit (`scope_version_created`), hash, compile, and persist a new `ScopeVersion` (max 90-day window). |
| `POST /api/engagements/[id]/scopes/[scopeId]/approve` | [`approve/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/scopes/%5BscopeId%5D/approve/route.ts) | Enforce `approver` role, two-person rule (`actor.id !== createdBy.id`), non-expired/non-rollback checks, and transition `draft` → `active`. |
| `POST /api/engagements/[id]/runs` | [`runs/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/runs/route.ts) | Enforce `tester` role & `active` status, rate/concurrency limits, run `executeRun()` (or `?async=true`), and persist run & connection logs. |
| `GET /api/engagements/[id]/report` | [`report/route.ts`](./apps/web/app/api/engagements/%5Bid%5D/report/route.ts) | Return the anchor-verified `EngagementReport` as JSON, or as a downloadable `.md` attachment with `?format=markdown`. |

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

- **Node.js `>=22.13.0 <27.0.0`** (required for built-in `node:sqlite`; verified on Node `v26.13.0`)
- **npm** (workspaces)

### Install & Run the Web Dashboard

```bash
npm install
npm run dev -w apps/web
```

Environment variables for `apps/web`:
- `SCOPE_GUARD_AUTH_SECRET`: HMAC secret (min 16 chars; **required in production**) for `sg_session` cookies.
- `SCOPE_GUARD_CHECKPOINT_SECRET`: Dedicated HMAC secret (min 16 chars; **required in production**) for external audit checkpoint anchoring.
- `SCOPE_GUARD_TOKENS`: JSON map of static operator Bearer tokens, e.g. `'{"alice-token":{"id":"alice","kind":"user"}}'`.
- `SCOPE_GUARD_ALLOWED_HOSTS`: Comma-separated `Host`/`Origin` allowlist (**required in production**; defaults to localhost/127.0.0.1 in dev).
- `SCOPE_GUARD_TRUSTED_PROXY_HOPS`: How many entries at the right of `X-Forwarded-For` were written by a proxy you control (a positive integer; **required in production**). Use `1` behind one proxy that overwrites or appends the header — the compose `front` service does — and raise it by one for each extra proxy. Do not publish the app directly: with nothing in front, `next start` only fills the header when a client left it out, so a client-supplied value is indistinguishable from the connection's address. At the default `0` the header is ignored and every client shares one authentication-failure budget, so in production authentication is refused with `503` until it is set, and for any request whose `X-Forwarded-For` holds no usable address.
- `SCOPE_GUARD_DNS_SERVERS`: Optional comma-separated DNS servers for `createDnsResolver`.
- `SCOPE_GUARD_DB_PATH`: Path to the SQLite database file (defaults to `.data/scope-guard.db`, or `:memory:` for ephemeral runs).
- `SCOPE_GUARD_CHECKPOINT_PATH`: Path to the append-only signed checkpoint log (defaults to `<dbPath>.checkpoints.jsonl`).

### Run the Docker Compose Stack

```bash
cp .env.example .env   # then replace the two placeholder secrets
docker compose up -d --build --wait
# open http://localhost:3000
```

Startup is health-gated, so nothing is worth opening until the door reports healthy:

- `cordon` runs the image's probe against the app on port 3000.
- `front` is not started until `cordon` is healthy (`depends_on: condition: service_healthy`), and its own probe then requests `/` through the door with a `Host` the app allows. A door that cannot reach the app is marked unhealthy, so `--wait` fails instead of leaving a published port that answers 502.

`--wait` blocks until both report healthy and exits non-zero if either never does; without it, `docker compose up -d` returns after the containers start, and the door appears once the app's probe has passed. That is why the CI compose job uses `--wait` instead of polling the port.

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

---

## License

MIT — see [LICENSE](LICENSE) for details.
