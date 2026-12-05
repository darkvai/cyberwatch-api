# CyberWatch: Deep Technical Analysis

> **Scope:** the full `CW_API` repository at commit `43c4a6b` plus the uncommitted working tree (the `crfs.js` → `csrf.js` rename, the 404 catch-all in `app.js`, and the Mongo `start_period` change).
> **Method:** a static read of every source, config, infra and test file. No code was changed. Tests were **not** executed, so behavioural claims come from reading the code, and the reasoning is given for each one.
> **Date:** 2026-12-04

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [System Overview](#2-system-overview)
3. [Runtime Architecture](#3-runtime-architecture)
4. [Request Pipeline & Middleware Order](#4-request-pipeline--middleware-order)
5. [Data Model](#5-data-model)
6. [Log Ingestion & Normalization](#6-log-ingestion--normalization)
7. [Correlation Engine](#7-correlation-engine)
8. [Incident Lifecycle](#8-incident-lifecycle)
9. [Authentication, Sessions & Authorization](#9-authentication-sessions--authorization)
10. [CSRF, CORS & Rate Limiting](#10-csrf-cors--rate-limiting)
11. [Redis State Layer](#11-redis-state-layer)
12. [Infrastructure & Deployment](#12-infrastructure--deployment)
13. [Testing & Quality Tooling](#13-testing--quality-tooling)
14. [Performance & Scalability](#14-performance--scalability)
15. [Consolidated Findings](#15-consolidated-findings)
16. [Recommended Roadmap](#16-recommended-roadmap)

---

## 1. Executive Summary

CyberWatch is a compact (about 1.5k LOC of application code) **SOC backend** built on Express 5, MongoDB/Mongoose 9, Redis (ioredis) and Zod 4. It ingests security telemetry (Winlogbeat via Logstash, CEF, native JSON) and normalizes it to one schema. It auto-discovers assets and runs a **MITRE ATT&CK-mapped sliding-window correlation engine**, backed by an atomic Redis Lua script. Correlated alerts become **deduplicated incidents** with SLA deadlines and a status state machine, worked by analysts in three tiers (L1/L2/L3).

**Strengths**

- A clean layering of routes → middleware → controllers → services → models.
- Correlation built on a sound primitive: a single atomic Lua script (prune, add, count, trigger and reset) with no read-modify-write races between replicas.
- Incident deduplication that is correct under concurrency: an atomic `findOneAndUpdate`, a **partial unique index** as the arbiter, and an E11000 retry-merge.
- Server-side opaque sessions in Redis, which replaced JWTs. This allows real logout and revocation.
- API keys that are high-entropy, stored only as SHA-256 hashes, shown once, cached with explicit eviction on revoke.
- Zod at the boundary, a global Mongoose `sanitizeFilter`, `select:false` on password hashes, and a fail-closed login limiter.

**Most serious issues (detailed in §15)**

| # | Severity | Issue |
|---|----------|-------|
| F1 | 🔴 Critical | `POST /register` is **unauthenticated and accepts `role: "L3"`**. Anyone can create an admin and mint ingestion API keys. |
| F2 | 🔴 High | Redis runs with `allkeys-lru` and 128 MB, so **sessions, rate-limit counters and correlation windows can be silently evicted**. |
| F3 | 🔴 High | MongoDB and Redis are published to the host (`27017`, `6379`) **with no authentication**. |
| F4 | 🟠 High | Optimistic concurrency is effectively **dead code**: Zod strips `__v` from the PATCH body. |
| F5 | 🟠 Medium | `escalateIncident` **bypasses the FSM**. A `Resolved` (terminal) ticket can be re-escalated. |
| F6 | 🟠 Medium | Event 4104 (PowerShell ScriptBlock) never reaches the T1059.001 regex, because script text isn't extracted. |
| F7 | 🟠 Medium | `POST /incidents` has no validation, so arbitrary fields can be mass-assigned and errors are echoed back. |
| F8 | 🟡 Medium | The integration tests predate CSRF and will 403. `npm test` isn't wired to Jest. |

---

## 2. System Overview

| Concern | Implementation |
|---|---|
| Runtime | Node 26 (alpine), CommonJS |
| HTTP | Express 5.2 (`/{*splat}` path syntax, async error propagation) |
| Persistence | MongoDB via Mongoose 9.4 |
| Hot state | Redis 8 via ioredis 6 (sessions, API-key cache, rate limits, correlation windows) |
| Validation | Zod 4 (`validate()` middleware plus a dedicated log schema) |
| Auth (humans) | bcrypt (cost 10) plus an opaque 256-bit session ID in an `sid` HttpOnly cookie, with the session stored in Redis |
| Auth (machines) | `Authorization: Bearer cw_live_<64 hex>`, SHA-256 lookup |
| CSRF | `csrf-csrf` v4 double-submit cookie |
| Rate limiting | `express-rate-limit` (Redis store for login, memory store for admin) |
| Docs | OpenAPI 3.0.3 via `swagger-ui-express` at `/api-docs` |
| Pipeline | Winlogbeat → Logstash (beats:5044 → HTTP output) → API |
| Tests | Jest, Supertest, mongodb-memory-server, k6 load script |

### Module map

```
server.js ──► connectDB() ──► app.listen
app.js
 ├─ /health                     routes/health.js           (public)
 ├─ /api-docs, /api-docs.json   config/swagger.js          (public)
 ├─ GET /v1/cyberwatch/csrf-token                           (public)
 ├─ csrfProtection (global from here down)
 ├─ /v1/cyberwatch/assets       routes/assetRouter.js      (session, L1-L3)
 ├─ /v1/cyberwatch/logs         routes/logsRouter.js       (GET session / POST API key)
 ├─ /v1/cyberwatch/incidents    routes/incidentRouter.js   (session, tiered)
 ├─ /v1/cyberwatch              routes/usersRouter.js      (login/register/logout/me)
 ├─ /v1/cyberwatch/admin        routes/admin.js            (session, L3)
 └─ /{*splat} → 404 JSON
```

---

## 3. Runtime Architecture

```mermaid
flowchart LR
    subgraph Endpoints
      WLB[Winlogbeat] -->|beats 5044| LS[Logstash 8.13]
      CEF[CEF source]
      PY[Python agent]
    end
    LS -->|POST /logs<br/>Bearer cw_live_| API
    CEF -->|POST /logs| API
    PY -->|POST /logs| API

    subgraph API[CyberWatch API :5000]
      direction TB
      N[normalizePayload] --> V[Zod logSchema] --> A[Asset upsert] --> L[LogEvent insert] --> C[Correlation engine] --> I[Incident create/dedupe]
    end

    API <--> R[(Redis 8<br/>sessions · apikey cache<br/>rate limits · ZSET windows)]
    API <--> M[(MongoDB<br/>analysts · apikeys · assets<br/>logevents TTL 7d · incidents)]
    UI[SOC dashboard] -->|sid cookie + x-csrf-token| API
```

**Key property:** ingestion is **fully synchronous**. A `POST /logs` returns only after the asset upsert, the log insert, the correlation evaluation and any incident write have completed ([logsIngestionService.js:80-85](src/services/logsIngestionService.js:80)). Correlation failures are caught and logged, so the log is still acknowledged.

---

## 4. Request Pipeline & Middleware Order

From [app.js](app.js):

| Order | Middleware | Notes |
|---|---|---|
| 1 | `healthRouter` at `/` | Mounted **before** body parsing, CORS and CSRF. Unauthenticated. Reveals uptime and dependency status. |
| 2 | Swagger UI and JSON | Public. Full API surface disclosed (acceptable for internal use, worth gating in prod). |
| 3 | `express.json()` / `urlencoded` | Default 100 KB limit. JSON parse errors fall to Express's default handler (HTML response, not JSON). |
| 4 | `cors({ origin: ORIGIN, credentials: true })` | `ORIGIN` is **missing from `.env.example`**. If it is unset, `cors` emits `Access-Control-Allow-Origin: *`. Browsers reject that with credentials, so the frontend breaks closed. The README shows a comma-separated `ORIGIN`, but `cors` treats a string as a single literal origin, so a comma list never matches. |
| 5 | `cookie-parser` | Unsigned cookies (no secret). Fine, since the sid is opaque. |
| 6 | `GET /csrf-token` | Issues a token and cookie. |
| 7 | `csrfProtection` | Global for every subsequent route, including `/login` and `/register`. |
| 8 | Routers | See module map. |
| 9 | 404 catch-all | Uncommitted change. Good. |

**Missing:**

- **No centralized error handler.** Thrown errors that escape controllers (for example `VersionError`, or a JSON `SyntaxError`) yield Express's default response. In non-production that response includes stack traces.
- **No security headers** (`helmet`): no HSTS, `X-Content-Type-Options` or frame protections.
- **No `app.set('trust proxy', …)`.** Behind a reverse proxy, every client shares the proxy's IP. That collapses the login rate limit into a global 5-per-15-minutes lockout and weakens the CSRF IP binding.
- **No request IDs or structured logging.** The app uses `console.*` only, which is ironic for a SOC platform.

---

## 5. Data Model

### 5.1 Collections

| Model | File | Key fields | Indexes |
|---|---|---|---|
| `Analyst` | [analyst.js](src/models/analyst.js) | `username` (unique), `password` (`select:false`), `role ∈ {L1,L2,L3}` default L1 | unique username |
| `ApiKey` | [ApiKey.js](src/models/ApiKey.js) | `key_hash`, `key_prefix` (16 chars), `consumer_name`, `scopes[]`, `revoked_at` | partial `{key_hash:1}` where `revoked_at:null` |
| `asset` | [asset.js](src/models/asset.js) | `hostname`, `ip_address`, `criticality` (free string) | **non-unique** `hostname` |
| `logEvent` | [logEvent.js](src/models/logEvent.js) | `asset_id`, `event_type`, `message`, `severity` (free string), `command_line` | TTL on `createdAt` = 7 days |
| `incident` | [incident.js](src/models/incident.js) | `title`, `severity` enum, `status` enum, `rule_id`, `related_logs[]`, `alert_count`, `due_at`, `asset_id`, `log_id`, `tags`, `last_seen`, `escalation_reason` | `rule_id`; **partial unique** `{asset_id, rule_id}` where `status ∈ {Open, In Progress, Escalated}` |

### 5.2 Observations

1. **Partial unique index as concurrency arbiter.** This is the cleverest piece of the schema. It allows exactly one active ticket per (asset, rule) while permitting unlimited historical `Resolved` tickets. Using `$in` inside `partialFilterExpression` requires a recent MongoDB (6.0+). `mongo:latest` satisfies this, but pin the image so a future major can't change the behaviour unnoticed.
2. **`asset.hostname` is not unique**, yet `discoverAndRegisterAsset` uses `findOneAndUpdate({hostname}, …, {upsert:true})`. MongoDB upserts are **not atomic against concurrent inserts without a unique index**. Two simultaneous first logs from a new host can create **duplicate assets**, which then split correlation windows (`cw:win:<rule>:<assetId>`) and break deduplication.
3. **Schema drift: `assigned_tier`.** `createOrDedupeSystemIncident` writes `assigned_tier: rule.assignedTier` ([incidentService.js:71](src/services/incidentService.js:71)), and `updateIncidentSchema` accepts `assigned_tier`, but the field **doesn't exist in the schema**. Mongoose strict mode silently drops it, so tier routing from the rules is lost.
4. **Retention mismatch.** Logs expire after 7 days. Incidents never expire and hold `related_logs` ObjectIds, so after a week evidence links dangle and `populate` returns nothing. For a SOC, evidence retention for open or forensic incidents usually needs to outlive raw telemetry.
5. **`log_id` vs `related_logs`.** Read paths populate `log_id`, but the correlation engine only fills `related_logs`, so system incidents render with no evidence. `related_logs` is never populated on read.
6. **Free-string fields.** `logEvent.severity` and `asset.criticality` have no enum. Zod guards ingestion, but the DB doesn't enforce it.
7. **Incident title bug.** The title is built from `savedLog.hostname` ([incidentService.js:67](src/services/incidentService.js:67)), but `LogEvent` has no `hostname` field. Every auto-generated title ends with **"on undefined"**.
8. **SLA.** `due_at` is computed once in a `pre('save')` hook (Critical 1 h, High 4 h, Medium 24 h, Low 48 h). It isn't recomputed on escalation or severity change, and nothing tracks breaches.

---

## 6. Log Ingestion & Normalization

### 6.1 Flow

```
POST /v1/cyberwatch/logs
  requireApiKey          → SHA-256(raw) → Redis cw:apikey:<hash> → Mongo fallback
  validateLog            → normalizePayload(req.body) → Zod logSchema → req.cleanLog
  receiveLog
    discoverAndRegisterAsset(hostname, ip)   (upsert, overwrites ip every time)
    saveLog(asset, log)
      LogEvent.save()
      correlationEngine.evaluate(savedLog, asset._id)   (errors swallowed)
  201 { logId }
```

### 6.2 Format detection ([logsIngestionService.js](src/services/logsIngestionService.js))

| Branch | Trigger | Mapping |
|---|---|---|
| Windows (Winlogbeat ECS) | `payload.winlog \|\| payload.host` | `event.code`/`winlog.event_id` through `WIN_EVENT_MAP` (4625→Auth_Failure, 4688/4104→Process_Creation, 1102→Audit_Log_Cleared); `command_line` from `process.command_line` or `winlog.event_data.CommandLine` |
| CEF | `payload.raw` starts with `CEF:` | pipe split; `shost`, `src` from extension; `Firewall_Deny` if name/sig matches `deny\|drop\|block` |
| Native | otherwise | pass-through |

### 6.3 Issues

- **4104 is mapped but blind.** Event 4104 (PowerShell Script Block Logging) carries its payload in `winlog.event_data.ScriptBlockText`, not `CommandLine`. The rule sees `command_line = null`, so `RULE_T1059_001_POWERSHELL` **never fires on 4104**, which is arguably the richest PowerShell signal available.
- **Branch detection is loose.** Any native-JSON payload that happens to contain a `host` key is routed to the Windows branch.
- **`normalizePayload(req.body)` then `req.body || req`.** The function is called with the body, but inside it treats the argument as a request. A JSON body that contains a top-level `body` field would have that nested object normalized instead.
- **The CEF parser is simplistic.** `key=([^\s]+)` truncates values containing spaces (`msg=…`, `cs1=…`), ignores CEF escaping (`\=`, `\|`), and has no word boundary, so `src=` can match within a longer key. The native branch drops `command_line`, so native-agent logs can never trigger the regex rules.
- **Winlogbeat severity.** `log.level` is usually `information`, which maps to `Low`, so a 1102 log-clear event is stored as Low severity. The resulting incident is still Critical, because severity comes from the rule.
- **Zod 4 deprecation.** `z.string().ipv4()` still works but is deprecated in v4 in favour of `z.ipv4()`. The `.or(z.string().min(7))` fallback means effectively any string of 7 or more characters is accepted as an IP, which was intended for IPv6.
- **Asset spoofing.** Hostname and IP are taken verbatim from the log. Any key holder can register unlimited assets or rewrite the IP of an existing asset. The asset also gets an extra **write on every log**, because `$set: {ip_address}` runs unconditionally.
- **API-key scopes are never checked.** `req.apiConsumer.scopes` is populated, but no route enforces `logs:write`. `createKey` also ignores the validated `scopes`, because only `consumer_name` is passed to `generateApiKey`.
- **No ingestion throttling or batching.** The Logstash `http` output with `format => "json"` sends **one event per HTTP request**, and each request costs 4-6 network round trips server-side (§14).

---

## 7. Correlation Engine

### 7.1 Rules ([correlationRules.js](src/config/correlationRules.js))

| Rule | MITRE | Event | Pattern | Threshold / window | Severity → tier |
|---|---|---|---|---|---|
| Brute force | T1110 | Auth_Failure | none | 5 / 2 min | High → L1 |
| PowerShell | T1059.001 | Process_Creation | `-enc`, `downloadstring`, `iex(`, `-ep bypass`, `-w hidden` | 1 | High → L2 |
| Port scan | T1046 | Firewall_Deny | none | 10 / 1 min | Medium → L1 |
| Log cleared | T1070.001 | Audit_Log_Cleared | none | 1 | Critical → L3 |
| Shadow delete | T1490 | Process_Creation | `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit … recoveryenabled no` | 1 | Critical → L3 |

### 7.2 Algorithm ([correlationEngine.js](src/services/correlationEngine.js))

1. Filter rules by `event_type`, then apply `matchPattern` against `command_line`.
2. **Threshold ≤ 1:** call `createOrDedupeSystemIncident` directly (fast path, no Redis).
3. **Threshold > 1:** run the atomic Lua script on `cw:win:<ruleId>:<assetId>`:

```lua
ZREMRANGEBYSCORE key -inf (now - windowMs)  -- prune
ZADD key now logId                          -- record
PEXPIRE key windowMs                        -- self-clean idle keys
count = ZCARD key
if count >= threshold then ids = ZRANGE key 0 -1; DEL key; return {1,count,ids} end
return {0,count,{}}
```

4. If Redis is unavailable, fall back to a per-process `Map` with the same semantics.

### 7.3 Assessment

**Correct and well-designed:**

- The whole check-and-reset is one atomic server-side operation, so N API replicas share consistent windows with no double-trigger.
- Using `logId` as the ZSET member makes a retried request idempotent within a window.
- Deleting the key on trigger gives "tumbling after trigger" semantics: the 6th failure starts a new count. Combined with incident dedupe, repeated bursts bump `alert_count` instead of spawning tickets.

**Limitations and risks:**

| Area | Detail |
|---|---|
| Clock source | `now` is the **API node's** `Date.now()`, not the event timestamp or Redis `TIME`. Clock skew between replicas distorts windows, and delayed or batched logs (Logstash retries, backfill) are scored by arrival time, not occurrence time. |
| Fallback divergence | The in-memory fallback is per process and unbounded (no eviction of idle keys, so it's a memory-growth vector during a long Redis outage). With several replicas it under-detects. That is acceptable as fail-open, but it should be surfaced in `/health` and metrics. |
| Entity scoping | Windows are per **asset** only. Distributed brute force (one account across many hosts), password spraying, and one source scanning many hosts are invisible. T1046 is keyed by the *reporting* host, not the scanning source IP. |
| Regex quality | `-enc` also matches `-encoding` and `-EncryptionKey`, which causes false positives. Obfuscation such as `^`-insertion, `-e `, `-ec`, or `IEX` without parentheses evades it. The pattern runs only on `command_line`. |
| Description | `Detected ${threshold} events…`. On dedupe the description is never updated, so it can understate the burst. |
| Synchronous | Evaluation runs inline per request. A slow Mongo write during a burst back-pressures ingestion directly. |
| Rule management | Rules are static code. There is no enable/disable switch, no per-asset suppression, and no versioning of which rule revision produced an incident. |

---

## 8. Incident Lifecycle

### 8.1 State machine ([incidentService.js:4-10](src/services/incidentService.js:4))

```mermaid
stateDiagram-v2
    [*] --> Open
    Open --> InProgress
    Open --> Escalated
    Open --> Resolved
    InProgress --> Escalated
    InProgress --> Resolved
    Escalated --> InProgress
    Escalated --> Resolved
    Flagged --> Open
    Flagged --> Resolved
    Resolved --> [*]
```

`Flagged` exists in the enum and the FSM, but **no code path enters it**, and it is excluded from the partial unique index. A `Flagged` system ticket would let a duplicate active ticket be created.

### 8.2 Create / dedupe (`createOrDedupeSystemIncident`)

1. Atomic `findOneAndUpdate(activeFilter, {$inc alert_count, $addToSet related_logs, $set last_seen})`.
2. If nothing matched, `Incident.create(...)`.
3. On E11000 (a concurrent creator won), retry step 1.

This is the textbook correct pattern. `sanitizeFilter:false` is needed because the filter legitimately uses `$in` and the global `sanitizeFilter` would otherwise wrap it in `$eq`. The filter is built entirely server-side, so that is safe.

### 8.3 Update path: optimistic concurrency doesn't work

`PATCH /incidents/:id` → `validate(updateIncidentSchema)` → controller reads `{status, __v}` from `req.body`.

- `validate()` **replaces `req.body` with the Zod-parsed object** ([inputValidation.js:9-10](src/middleware/inputValidation.js:9)).
- `z.object()` strips unknown keys by default, and `__v` isn't in the schema.
- So `__v` is **always `undefined`**, `expectedVersion !== undefined` is never true, and the explicit 409 path ([incidentService.js:111](src/services/incidentService.js:111)) is unreachable over HTTP. The unit test passes because it calls the service directly.

What still happens: the "legacy" path does `findById` → `save()`. Because the schema sets `optimisticConcurrency: true`, a truly concurrent write raises a Mongoose `VersionError`. That error isn't mapped to 409, so the client sees a **500**.

Related gaps:

- The schema makes `status` optional and accepts `assigned_tier`/`notes`, but the controller **requires** `status` and ignores the other two. An `assigned_tier`-only PATCH returns 400 "Invalid status provided", and `notes` is silently discarded.
- No audit trail: who changed what, when, and why isn't recorded anywhere.

### 8.4 Escalation bypasses the FSM

`PUT /incidents/:id/escalate` runs `findByIdAndUpdate(id, {status:'Escalated', …})` with no transition check:

- `Resolved → Escalated` is possible, which breaks the "terminal state" invariant.
- If a newer active ticket already exists for the same (asset, rule), the re-activation violates the partial unique index. The resulting E11000 surfaces as a **500**.
- Query-style updates don't participate in Mongoose's `optimisticConcurrency` (which applies to `save()`), so escalations are invisible to version checks.
- `escalateIncidentSchema` allows an empty string after `trim()`. The controller catches it, but the schema should use `.min(1)`.

### 8.5 Manual creation is mass-assignable

`POST /incidents` has **no validation**. `addIncident` spreads `req.body` into the document. Any authenticated L1 can set `status`, `rule_id`, `asset_id`, `related_logs`, `alert_count`, `tags` and so on (`analyst_id` is overwritten, and `due_at` is recomputed by the hook). Consequences:

- A manual ticket with a chosen `rule_id` and `asset_id` **captures future correlated alerts** for that pair, because they dedupe into it.
- A ticket can be created directly in `Resolved`, bypassing the FSM.
- The 500 response includes `details: error.message`, which leaks internals.

### 8.6 Delete

L3-only hard delete with no soft-delete, tombstone or audit record. For incident-response evidence this is usually unacceptable; prefer `archived_at` plus an audit log.

---

## 9. Authentication, Sessions & Authorization

### 9.1 Login flow

```
POST /login  (loginLimiter → CSRF → Zod)
  Analyst.findOne({username}).select('+password')
  bcrypt.compare
  sessionId = randomBytes(32).hex
  SET cw:session:<id> {id,username,role} EX 28800
  Set-Cookie: sid=<id>; HttpOnly; SameSite=Lax; Secure(prod); Max-Age=8h
```

**Good:** 256-bit opaque ID, server-side state, HttpOnly cookie, a password hash excluded by default, and real logout (`DEL` of the session key).

**Issues:**

| Issue | Detail |
|---|---|
| **F1: open self-registration with role choice** | `POST /register` has no `requireAuth`/`requireRole`, and `registerSchema` accepts `role: 'L3'`. Anyone who can reach the API can create an L3, mint `cw_live_` keys (and so inject arbitrary telemetry and fabricate or suppress incidents), and delete incidents. The integration test itself does this. Registration should be L3-only (or bootstrap-only), with role assignment allowed solely for L3 callers. |
| Username enumeration via timing | An unknown user returns before `bcrypt.compare`, which is fast. A known user pays roughly 50-100 ms of bcrypt. Run a dummy compare on misses. |
| Error classification by regex | The controller maps errors to 401 by matching `/invalid\|credentials\|password\|not found/i` on `error.message`. That is brittle; use typed errors. |
| No session rotation or binding | No per-user session index, so you **can't revoke all sessions for a user** (on password change, role demotion or termination). The role is cached in the session for 8 h, so **demoting an analyst doesn't take effect until expiry**. |
| Absolute TTL only | 8 h absolute, no idle timeout. That is reasonable for shift work, but SOC tooling often wants a 15-30 min idle timeout on privileged tiers. |
| bcrypt cost 10 | Acceptable. 12 is the modern default for admin-grade accounts. |
| Password policy | Length 8-128 only. No breach-list or complexity check, and no MFA (expected for L3 in a SOC). |
| Dead code | `authService.registerAnalyst` (it omits the required `name`, so it would fail) and `analystController.getAllAnalyst` are unused. The README and `.env.example` still describe JWT and `JWT_SECRET`. |

### 9.2 Authorization

`requireRole(...roles)` checks against explicit allow-lists:

| Endpoint | L1 | L2 | L3 |
|---|:-:|:-:|:-:|
| GET assets / logs / incidents / incident by id | ✅ | ✅ | ✅ |
| POST incidents | ✅ | ✅ | ✅ |
| PATCH incident, PUT escalate | ❌ | ✅ | ✅ |
| DELETE incident | ❌ | ❌ | ✅ |
| API-key CRUD | ❌ | ❌ | ✅ |
| POST register | 🌐 public | 🌐 | 🌐 |

There is no object-level authorization (any analyst sees every incident). That is normal for a single-tenant SOC, but it matters if multi-tenancy is ever planned.

`requireAuth` checks Redis readiness **before** the cookie, so a request with no cookie returns 503 (not 401) during a Redis outage. That's minor, but it confuses clients and monitoring.

### 9.3 Machine auth (API keys)

- Format: `cw_live_` + 32 random bytes in hex. 256 bits of entropy, so unsalted SHA-256 is appropriate (no need for bcrypt). Lookup is by hash equality in Mongo, which avoids timing comparisons.
- Cache: `cw:apikey:<sha256>` → metadata, 300 s TTL. Revocation evicts the key. If eviction fails, a revoked key stays valid for up to 5 minutes; that is an acceptable, documented trade-off.
- `listKeys` correctly omits hashes.
- **Gaps:** no scope enforcement, no expiry or rotation, no `last_used_at`, and no per-key rate limit.

---

## 10. CSRF, CORS & Rate Limiting

### 10.1 CSRF ([csrf.js](src/middleware/csrf.js))

The double-submit cookie (`csrf-csrf` v4), HMAC'd with `CSRF_SECRET`, is bound to `sid`, or to the client IP before login.

| Observation | Impact |
|---|---|
| `CSRF_SECRET` **is not in `.env.example`** | A fresh deployment without it gives `getSecret()` → `undefined`. Depending on the library's handling, that is either a crash on first token or an HMAC with an empty key. Fail fast at boot instead. |
| The identifier changes across login | Tokens minted before login are bound to the IP, and after login the identifier becomes `sid`. The frontend **must re-fetch `/csrf-token` after login**, or every subsequent mutation returns 403. This should be documented in Swagger. |
| Bypass on `Bearer cw_live_` prefix | Any request whose `Authorization` header merely *starts with* `Bearer cw_live_` skips CSRF on **every route**, not just `POST /logs`. Cookie auth still applies on those routes. This isn't exploitable cross-site today, because browsers can't attach a custom `Authorization` header cross-origin without a CORS preflight that the origin check would reject. It is, however, a defense-in-depth hole: scope the bypass to the ingestion route, or skip CSRF only after the key has actually been verified. |
| `SameSite=Lax` sid with `SameSite=Strict` CSRF cookie | Sensible layering. |

### 10.2 CORS

See §4: an unset `ORIGIN` gives `*`, which breaks credentials, and the README's comma list is treated as one literal origin. Parse `ORIGIN.split(',')` into an array.

### 10.3 Rate limiting

| Limiter | Store | Policy | Notes |
|---|---|---|---|
| `loginLimiter` | Redis (`cw:rl:login:`) | 5 / 15 min / IP | `passOnStoreError:false` fails closed (good). Keyed only by IP: no per-username lockout, and without `trust proxy` it is global behind a proxy. Counters live in an `allkeys-lru` Redis and can be evicted (F2). |
| `adminApiKeysLimiter` | **Memory** | 100 / 15 min / IP | Per-process, so ineffective with several replicas. Uses the legacy `max` option. |
| Ingestion, register, incidents | — | **None** | `/register` is unauthenticated and unthrottled, which allows mass account creation (F1 makes this worse). |

---

## 11. Redis State Layer

| Keyspace | Purpose | TTL | Consequence of loss |
|---|---|---|---|
| `cw:session:<id>` | Analyst sessions | 8 h | Forced logout |
| `cw:apikey:<sha256>` | Key metadata cache | 300 s | Extra Mongo lookup (harmless) |
| `cw:rl:login:<ip>` | Login throttle | 15 min | **Brute-force protection reset** |
| `cw:win:<rule>:<asset>` | Correlation ZSETs | = window | **Missed detections** |

**F2: eviction policy.** Compose starts Redis with `--maxmemory 128mb --maxmemory-policy allkeys-lru`. Under memory pressure (a burst across many assets, or a session flood from open registration), Redis may evict **any** key, including active sessions, rate-limit counters and partially filled detection windows. An attacker can deliberately churn memory to reset their own brute-force counters or blind T1110/T1046. Prefer `noeviction` (writes fail loudly) or `volatile-lru` with ample headroom. Better still, separate the cache keys from the security-state keys.

Other notes:

- No persistence is configured (no AOF/RDB in the command), so a container restart logs everyone out and clears windows. That may be acceptable, but make it an explicit decision.
- `maxRetriesPerRequest: 2` plus `isRedisReady()` gating gives fast failure. The fallback behaviour differs by component: sessions and login fail closed (503), API keys fall back to Mongo, and correlation fails open to memory. That split is reasonable and should be documented.
- `resetState()` calls `flushdb()` only when `NODE_ENV==='test'`, and `setupRedis.js` double-checks the DB index. That's a good safety rail.

---

## 12. Infrastructure & Deployment

### 12.1 Dockerfile

- **Good:** two-stage build, `npm ci --omit=dev`, runs as `node`, and a `HEALTHCHECK` with no curl dependency.
- `COPY . .` relies on `.dockerignore`; confirm it excludes `.env`, `coverage/`, `tests/` and `.git`.
- The healthcheck is a **TCP connect only**, so it reports healthy even when Mongo or Redis are down. Hitting `/health`, which already returns 503 on degradation, would gate the Logstash `depends_on` correctly.
- `node:26-alpine` is unpinned by digest.

### 12.2 docker-compose

| Issue | Severity |
|---|---|
| **F3:** `27017:27017` and `6379:6379` published with **no auth** on Mongo or Redis | 🔴 On any host with a reachable interface, this is full data read/write and session forgery (an attacker can `SET cw:session:x '{"id":…,"role":"L3"}'`). Remove the port mappings or bind to `127.0.0.1`, and enable auth/ACLs. |
| `mongo:latest` and unpinned images | 🟡 A non-reproducible stack, and the partial-index `$in` behaviour depends on the server version. |
| Logstash `5044` published, beats input without TLS or client certs | 🟠 Anyone who can reach 5044 can inject events, which are forwarded with the trusted API key. |
| `CYBERWATCH_API_KEY` env for Logstash must be minted *after* first boot | 🟡 A chicken-and-egg bootstrap. Document it, or add a seed script. |
| No resource limits on `backend` | 🟡 |
| `server.js` has no graceful shutdown (SIGTERM → close server, Mongo, Redis) | 🟡 In-flight ingestion is dropped on `docker stop`. `closeRedis()` exists but is never called. |

### 12.3 Boot sequence

`server.js` wraps a **non-awaited** promise in `try/catch`, so the catch is dead code. `connectDB` exits the process on failure itself, and Redis connects lazily, so the API can start serving before Redis is ready (requests then get 503s until it is). `mongoose.set('sanitizeFilter', true)` is applied *after* connect, which is fine because it is global, but the intent reads more clearly before connect.

---

## 13. Testing & Quality Tooling

| Suite | Coverage |
|---|---|
| `tests/unit/ingestion.test.js` | Winlogbeat, CEF and native normalization; severity mapping |
| `tests/unit/correlation.test.js` | Sliding window with fake timers, single-event rules, reset after trigger |
| `tests/unit/incidentService.test.js` | Concurrent dedupe, 409 OCC (service-level), FSM, SLA, re-open after resolve |
| `tests/integration/cyberwatch.e2e.test.js` | Register, login, RBAC, API keys, ingestion → incidents, lifecycle, logout |
| `tests/integration/redis.test.js` | Health, API-key cache, ZSET reset, revocation eviction, 429 limiter |
| `tests/load/cyberwatch.k6.js` | Ramping 20 → 150 rps ingestion plus MITRE bursts; p95 < 150 ms threshold |
| `scripts/test-endpoints.js` | 1.1k-line manual smoke script |

**Gaps (from reading the code; not executed):**

- **`npm test` is still the npm placeholder** (`echo "Error: no test specified" && exit 1`), so Jest never runs via the standard entry point and there's no CI hook.
- **The integration suites predate the CSRF middleware.** They `POST /register`, `/login` and `/logout` without fetching `/csrf-token` or sending `x-csrf-token`, so they will fail with 403 since commit `43c4a6b`.
- Test names and the k6 script still reference a `jwt` cookie (`extractJwtCookie`). After the session migration, k6 authentication silently sends an empty cookie.
- The e2e suite **codifies F1**: it self-registers an L3 without authentication.
- There are no tests for HTTP-level OCC (which would have caught F4), FSM bypass via escalate, 4104 handling, mass assignment, duplicate-asset races, or Redis eviction.
- The repository has no lint, formatting or type checking (ESLint, Prettier, `// @ts-check`/JSDoc), and no dependency audit in CI.

---

## 14. Performance & Scalability

**Per-log server cost (single-event path):** an API-key cache `GET`, an asset `findOneAndUpdate` (a write, every time), a `LogEvent` insert, and either a Redis `EVALSHA` or an incident `findOneAndUpdate`, with a possible `create`. That is roughly **4-6 round trips, all serial** and in the request path.

| Bottleneck | Effect | Mitigation |
|---|---|---|
| Asset upsert on every log | A write amplification hot spot on busy hosts | Cache hostname→assetId in Redis, and update the IP only when it changes |
| Synchronous correlation | Ingestion latency = DB latency; bursts back up into Logstash | Ack after insert, then correlate via a queue (Redis Streams / BullMQ) |
| One event per HTTP request | Per-request overhead dominates | Logstash `format => "json_batch"` plus a batch endpoint with `insertMany` |
| Unbounded `GET /incidents`, `GET /assets` | O(n) responses with 3 `populate` joins each | Cursor pagination and filtering (status, severity, date) |
| `GET /logs` fixed at 100 | No search, filter or paging | Query params and a `{asset_id, createdAt}` compound index |
| No index on `incident.status`/`createdAt` | Dashboard sorts scan the collection | `{status:1, createdAt:-1}` |
| `logevents` with no `asset_id` index | Per-asset log views scan | `{asset_id:1, createdAt:-1}` |

Horizontal scaling is **mostly ready**: sessions, windows, key cache and login limits live in Redis. Two things block it: the memory-backed admin limiter, and the per-process correlation fallback.

---

## 15. Consolidated Findings

Severity reflects impact in a realistic deployment of this repository as-is.

| ID | Sev | Area | Finding | Location | Recommendation |
|---|---|---|---|---|---|
| F1 | 🔴 Critical | AuthZ | Unauthenticated `/register` accepts any `role`, including L3 | [usersRouter.js:31](src/routes/usersRouter.js:31), [inputSchemas.js:16](src/validators/inputSchemas.js:16) | Require `requireAuth` + `requireRole('L3')`; add a one-time bootstrap path for the first admin |
| F2 | 🔴 High | Redis | `allkeys-lru` can evict sessions, rate limits and detection windows | [docker-compose.yaml:23](docker-compose.yaml:23) | `noeviction` or `volatile-lru` with headroom; consider separate instances or DBs |
| F3 | 🔴 High | Infra | Mongo and Redis exposed without auth | [docker-compose.yaml:6-7,24-25](docker-compose.yaml:6) | Drop port mappings, enable auth/ACL, use TLS on beats |
| F4 | 🟠 High | Integrity | `__v` stripped by Zod, so the HTTP OCC path is unreachable; `VersionError` returns 500 | [inputValidation.js:9](src/middleware/inputValidation.js:9), [incidentController.js:43](src/controllers/incidentController.js:43) | Add `__v: z.number().int()` to the schema; map `VersionError` to 409 |
| F5 | 🟠 Medium | Lifecycle | Escalate bypasses the FSM (`Resolved → Escalated`), with a possible E11000 → 500 | [incidentService.js:157](src/services/incidentService.js:157) | Route through the same FSM and version check |
| F6 | 🟠 Medium | Detection | 4104 ScriptBlockText is never extracted, so T1059.001 is blind to it | [logsIngestionService.js:24](src/services/logsIngestionService.js:24) | Map `event_data.ScriptBlockText` into the matched field |
| F7 | 🟠 Medium | Input | `POST /incidents` is unvalidated (mass assignment, alert capture, FSM bypass, error leakage) | [incidentRouter.js:22](src/routes/incidentRouter.js:22), [incidentService.js:22](src/services/incidentService.js:22) | Add a Zod schema with an explicit allow-list; drop `details` |
| F8 | 🟡 Medium | Quality | Integration tests lack CSRF handling; `npm test` isn't wired; k6 still uses a `jwt` cookie | `package.json`, `tests/` | Update the tests and set `"test": "jest"` |
| F9 | 🟡 Medium | Data | Non-unique `asset.hostname` plus upsert lets concurrent first logs create duplicate assets | [asset.js:5](src/models/asset.js:5) | Add a unique index on the normalized hostname |
| F10 | 🟡 Medium | Data | `assigned_tier` isn't in the schema, so it is silently dropped; `notes` is ignored | [incident.js](src/models/incident.js) | Add the fields, or remove them from the rules and schema |
| F11 | 🟡 Medium | Sessions | No per-user session index, so roles and revocation are stale for up to 8 h | [authService.js:62](src/services/authService.js:62) | Keep a `cw:user-sessions:<id>` set; re-check the role on sensitive routes |
| F12 | 🟡 Medium | Config | `CSRF_SECRET` and `ORIGIN` are missing from `.env.example`; JWT docs are stale; `ORIGIN` comma lists aren't parsed | [.env.example](.env.example), [app.js:24](app.js:24) | Validate env at boot (Zod); update the docs |
| F13 | 🟡 Low | CSRF | `Bearer cw_live_` prefix skips CSRF globally | [csrf.js:28](src/middleware/csrf.js:28) | Scope it to `POST /logs` |
| F14 | 🟡 Low | Auth | Username enumeration via bcrypt timing | [authService.js:43](src/services/authService.js:43) | Run a dummy hash compare on misses |
| F15 | 🟡 Low | Detection | Incident title reads "on undefined" (`savedLog.hostname`) | [incidentService.js:67](src/services/incidentService.js:67) | Pass the asset hostname explicitly |
| F16 | 🟡 Low | Evidence | `related_logs` isn't populated on read; logs expire at 7 days while incidents persist | [incidentService.js:12](src/services/incidentService.js:12), [logEvent.js:31](src/models/logEvent.js:31) | Populate `related_logs`; snapshot evidence onto the incident or extend retention |
| F17 | 🟡 Low | Ops | No central error handler, helmet, `trust proxy`, graceful shutdown or structured logs | [app.js](app.js), [server.js](server.js) | Add them as baseline hardening |
| F18 | 🟡 Low | API keys | Scopes are never enforced; `createKey` ignores requested scopes | [apiAuth.js](src/middleware/apiAuth.js), [apiKeyController.js:8](src/controllers/apiKeyController.js:8) | Add a `requireScope('logs:write')` check |
| F19 | 🟡 Low | Detection | Correlation uses arrival time on the API node clock; windows are asset-scoped only | [correlationEngine.js:24](src/services/correlationEngine.js:24) | Use the event timestamp (bounded) or Redis `TIME`; add user- and source-IP-keyed rules |
| F20 | ⚪ Info | Hygiene | Dead code (`registerAnalyst`, `getAllAnalyst`, unused `zod/locales` import); `Flagged` state is unreachable | various | Remove it, or wire it up |

---

## 16. Recommended Roadmap

**Phase 0: stop the bleeding (hours)**
1. Lock down `/register` (F1).
2. Unpublish the Mongo and Redis ports and enable auth (F3).
3. Change the Redis eviction policy (F2).
4. Add `CSRF_SECRET` and `ORIGIN` to `.env.example`, and fail fast at boot if any required env var is missing (F12).

**Phase 1: correctness (days)**
5. Accept `__v` in the PATCH schema and map `VersionError` to 409 (F4).
6. Make escalate respect the FSM (F5).
7. Add a Zod schema for `POST /incidents` (F7).
8. Add a unique hostname index (F9). Add `assigned_tier` and `notes` to the schema (F10). Fix the incident title (F15). Populate `related_logs` (F16).
9. Extract 4104 `ScriptBlockText` (F6).
10. Fix the tests for CSRF and sessions, wire `npm test`, and add CI (F8).

**Phase 2: hardening (1-2 weeks)**
11. Add a central error handler, `helmet`, `trust proxy`, `pino` with request IDs, and graceful shutdown (F17).
12. Add a per-user session registry with revoke-all, and MFA for L3 (F11).
13. Enforce API-key scopes and track `last_used_at`; add a per-key ingestion rate limit (F18).
14. Add an audit-log collection covering status changes, escalations, deletes, key mint/revoke and logins. Replace hard delete with archive.

**Phase 3: scale & detection maturity**
15. Move to async correlation via Redis Streams, batch ingestion (`json_batch` + `insertMany`), and an asset-ID cache (§14).
16. Use event-time windows with lateness bounds, and add multi-entity keys (user, source IP) for spraying and scan detection (F19).
17. Move rules from code to data: enable/disable, suppression lists, rule versioning on incidents, and a Sigma-compatible subset.
18. Add pagination and filtering on every list endpoint, plus compound indexes.

---

*Generated from a static review of the repository. No source files were modified.*
