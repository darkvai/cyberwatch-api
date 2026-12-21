# 🛡️ CyberWatch

![Node.js](https://img.shields.io/badge/Node.js-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-000000?style=for-the-badge&logo=express&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-47A248?style=for-the-badge&logo=mongodb&logoColor=white)
![Mongoose](https://img.shields.io/badge/Mongoose-880000?style=for-the-badge&logo=mongoose&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-FF4438?style=for-the-badge&logo=redis&logoColor=white)
![Zod](https://img.shields.io/badge/Zod-3E67B1?style=for-the-badge&logo=zod&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Logstash](https://img.shields.io/badge/Logstash-005571?style=for-the-badge&logo=logstash&logoColor=white)
![Jest](https://img.shields.io/badge/Jest-C21325?style=for-the-badge&logo=jest&logoColor=white)

**A Security Operations Center (SOC) backend built with Node.js, Express, MongoDB and Redis.**

CyberWatch ingests security logs from Windows endpoints (Winlogbeat via Logstash), firewalls (CEF) and custom agents, and normalizes them into a single schema. It then runs each log through a MITRE ATT&CK-mapped correlation engine, which automatically opens and deduplicates incident tickets for a tiered (L1/L2/L3) analyst team.

📐 **[Architecture documentation](docs/arch/README.md):** context, functional, information and concurrency views, with diagrams, the key design decisions and their trade-offs.

---

## Key Features

- **Multi-format log ingestion.** Accepts Windows Event Logs (Winlogbeat / Logstash), CEF (Common Event Format) and a native JSON schema, all normalized into one canonical structure and validated with Zod.
- **Automatic asset discovery.** New hosts are registered as assets on their first log (upsert by lowercase hostname).
- **MITRE ATT&CK correlation engine.** Sliding-window rules are evaluated by an **atomic Redis Lua script** (prune → add → count → trigger → reset in one step), so multiple API instances share consistent windows. If Redis is unavailable it falls back to an in-memory window.

  | Rule ID | Technique | Trigger | Severity |
  |---------|-----------|---------|----------|
  | `RULE_T1110_BRUTE_FORCE` | T1110 Brute Force | ≥ 5 `Auth_Failure` events in 2 min | High |
  | `RULE_T1059_001_POWERSHELL` | T1059.001 PowerShell | Encoded / hidden / download-cradle PowerShell (single event) | High |
  | `RULE_T1046_PORT_SCAN` | T1046 Network Service Discovery | ≥ 10 `Firewall_Deny` events in 1 min | Medium |
  | `RULE_T1070_001_LOG_CLEAR` | T1070.001 Clear Windows Event Logs | Security log cleared, event 1102 (single event) | Critical |
  | `RULE_T1490_SHADOW_DELETE` | T1490 Inhibit System Recovery | `vssadmin` / `wmic` shadow-copy deletion, `bcdedit` recovery off | Critical |

- **Incident deduplication.** A partial unique index allows only one active ticket per *(asset, rule)*. Repeated alerts atomically increment `alert_count` and append `related_logs` instead of opening new tickets.
- **Incident lifecycle rules.** Status changes must follow allowed transitions (`Open → In Progress → Escalated → Resolved`; `Resolved` is final). Mongoose optimistic concurrency (`__v`) returns **409 Conflict** when two analysts update the same ticket at once.
- **SLA deadlines.** Each new ticket gets an automatic `due_at` based on severity (Critical 1 h · High 4 h · Medium 24 h · Low 48 h).
- **Server-side sessions.** Analysts log in with bcrypt-hashed passwords and receive an opaque, random 256-bit session ID in an **HttpOnly `sid` cookie**. The session lives in Redis for 8 hours, so logout really deletes it.
- **CSRF protection.** Double-submit CSRF tokens (`csrf-csrf`) are required on every state-changing request. Only log ingestion (`POST /logs`) with an API key is exempt.
- **Role-based access control.** Three SOC tiers: L1 views, L2 updates and escalates, and L3 manages analysts and API keys and can delete tickets.
- **API-key machine authentication.** Log shippers authenticate with `Bearer cw_live_…` keys. Only a SHA-256 hash is stored, the raw key is shown once, and verified keys are cached in Redis with immediate eviction on revocation.
- **Rate limiting.** Login is limited to 5 attempts per 15 minutes per IP, with counters stored in Redis. The API-key admin routes are limited to 100 requests per 15 minutes per IP.
- **Operations-friendly.** `/health` reports MongoDB and Redis status, OpenAPI docs are served at `/api-docs`, and a GitLab CI pipeline tests, lints and audits the code, then publishes the Docker image.

---

## Architecture

```mermaid
flowchart LR
    WLB[Winlogbeat] -->|beats :5044| LS[Logstash]
    LS -->|POST /logs<br/>Bearer cw_live_…| API
    CEF[CEF source] -->|POST /logs| API
    PY[Custom agent] -->|POST /logs| API
    UI[Analyst dashboard] -->|sid cookie + x-csrf-token| API

    subgraph API[CyberWatch API]
      direction TB
      N[Normalize] --> V[Validate · Zod] --> A[Asset discovery] --> L[Store log] --> C[Correlation engine] --> I[Incident create / dedupe]
    end

    API <--> R[(Redis<br/>sessions · API-key cache<br/>rate limits · sliding windows)]
    API <--> M[(MongoDB<br/>analysts · API keys · assets<br/>logs · incidents)]
```

Ingestion is synchronous: `POST /logs` responds after the log is stored and correlated. A correlation error is logged but doesn't reject the log.

This is an overview. The [architecture documentation](docs/arch/README.md) describes each part in detail: functional elements, data model and incident lifecycle, and how concurrent requests are kept consistent.

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Runtime | Node.js (Docker image: `node:26-alpine`) |
| Framework | Express 5 |
| Database | MongoDB with Mongoose 9 |
| Cache / state | Redis 8 via `ioredis` (sessions, API-key cache, rate limits, correlation windows) |
| Auth | bcrypt + Redis-backed sessions (HttpOnly `sid` cookie) · SHA-256 API keys |
| Security | `csrf-csrf` (double-submit), `express-rate-limit` + `rate-limit-redis`, CORS |
| Validation | Zod 4 |
| API docs | OpenAPI 3 via `swagger-ui-express` |
| Log pipeline | Logstash 8 (Beats input → HTTP output) |
| Testing | Jest, Supertest, `mongodb-memory-server`, k6 (load) |
| Code quality | ESLint, Prettier, `npm audit` |
| Delivery | Docker, Docker Compose, GitLab CI → Docker Hub |

---

## Project Structure

```
cyberwatch-api/
├── app.js                        # Express app: sanitizeFilter, CORS, CSRF, routes, 404
├── server.js                     # Entry point: connects MongoDB, starts the listener, graceful shutdown
├── Dockerfile                    # Multi-stage, non-root production image
├── docker-compose.yaml           # MongoDB + Redis + API + Logstash
├── .gitlab-ci.yml                # test, lint, audit → build & push image
├── eslint.config.js              # ESLint rules (Prettier: .prettierrc.json)
├── logstash/
│   └── logstash.conf             # Beats :5044 → POST /v1/cyberwatch/logs
├── scripts/
│   ├── seed-admin.js             # Idempotent bootstrap of the first L3 analyst
│   └── test-endpoints.js         # Manual smoke-test script
├── src/
│   ├── config/
│   │   ├── env.js                # Validates environment variables at startup (Zod)
│   │   ├── NoSQLconnection.js    # Mongoose connection
│   │   ├── redis.js              # ioredis client + sliding-window Lua script
│   │   ├── correlationRules.js   # MITRE ATT&CK detection rules
│   │   └── swagger.js            # OpenAPI specification
│   ├── controllers/              # HTTP handlers (thin, delegate to services)
│   ├── middleware/
│   │   ├── authMiddleware.js     # Redis session check (requireAuth) + RBAC (requireRole)
│   │   ├── apiAuth.js            # Bearer API-key verification
│   │   ├── csrf.js               # Double-submit CSRF (skipped only for API-key POST /logs)
│   │   ├── inputValidation.js    # Generic Zod validate() middleware
│   │   └── logValidations.js     # Normalize + validate incoming logs
│   ├── models/                   # Analyst, ApiKey, Asset, Incident, LogEvent
│   ├── routes/                   # Routers per domain + /health
│   ├── services/
│   │   ├── logsIngestionService.js   # Normalize → store → correlate
│   │   ├── correlationEngine.js      # Rule matching + Redis sliding windows
│   │   ├── incidentService.js        # Create/dedupe, status rules, escalation
│   │   ├── assetService.js           # Upsert-based asset discovery
│   │   ├── analystService.js         # provisionAnalyst (hashing + create)
│   │   ├── authService.js            # Login → Redis session
│   │   └── apiKeyService.js          # Generate / verify / revoke API keys
│   └── validators/
│       └── inputSchemas.js       # Zod schemas for request bodies and params
└── tests/
    ├── helpers/csrf.js           # CSRF token helpers for Supertest
    ├── setupRedis.js             # Redis test-DB setup/teardown
    ├── unit/                     # env, ingestion, correlation, incidentService
    ├── integration/              # end-to-end API flow, Redis state layer
    └── load/cyberwatch.k6.js     # k6 load test
```

---

## Getting Started

### Prerequisites

- **Docker** and **Docker Compose** (recommended), or
- **Node.js ≥ 20**, plus MongoDB ≥ 6 and Redis ≥ 7 running locally

### 1. Clone & install

```bash
git clone https://gitlab.com/darkvai/cyberwatch-api.git
cd cyberwatch-api
npm install
```

### 2. Configure the environment

```bash
cp .env.example .env
```

Then edit `.env`. The API checks these values at startup and exits with a list of the invalid ones. **Replace at least `CSRF_SECRET` and `ORIGIN`**, because their placeholders are rejected.

| Variable | Required | Description |
|----------|:--------:|-------------|
| `PORT` | | HTTP port (default `3000`; the Docker setup uses `5000` internally) |
| `NODE_ENV` | | `development` (default), `production` or `test`. `production` enables secure cookies and makes `MONGO_URI`, `REDIS_URL`, `CSRF_SECRET` and `ORIGIN` mandatory |
| `MONGO_URI` | in production | MongoDB connection string. Docker Compose sets it for the API container |
| `REDIS_URL` | in production | Redis connection string. Docker Compose sets it for the API container |
| `MONGO_ROOT_USERNAME` / `MONGO_ROOT_PASSWORD` | for Docker | MongoDB credentials, applied when the data volume is first created |
| `REDIS_PASSWORD` | for Docker | Redis password |
| `CSRF_SECRET` | in production | Random secret used to sign CSRF tokens, at least 32 characters |
| `ORIGIN` | in production | Frontend URLs allowed to call the API from a browser (CORS), separated by commas, without a trailing slash. Example: `http://localhost:5173,https://soc.example.com`. Default: `http://localhost:3000` |
| `SEED_ADMIN_USERNAME` / `SEED_ADMIN_PASSWORD` | for seeding | Credentials for the first L3 analyst |
| `CYBERWATCH_API_KEY` | for Logstash | Ingestion key used by the Logstash container |
| `REDIS_TEST_DB` | | Redis database index used by the tests (default `1`) |
| `TEST_RATE_LIMIT` | | Set to `true` only to test login 429s in Jest |

Generate secrets with:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

> [!NOTE]
> Use only letters and digits in the MongoDB and Redis passwords (the command above does). Docker Compose puts them in connection URLs, where characters such as `@`, `:` and `/` would break the address.

### 3. Start the stack

**Docker (MongoDB + Redis + API + Logstash):**

```bash
docker compose up -d
```

The API is published at **`http://localhost:5500`**. Compose uses the pre-built image `zeroth01/cyberwatch-api` from Docker Hub.

The API container is `healthy` once `/health` confirms that MongoDB and Redis are both up. Logstash waits for this before it starts.

**Local Node.js (API on your machine, databases in Docker):**

MongoDB isn't published on your machine by default. Create a `docker-compose.override.yml` file (ignored by Git) to open its port locally:

```yaml
services:
    mongodb:
        ports:
            - '127.0.0.1:27017:27017'
```

In `.env`, include the credentials in both connection strings:

```bash
MONGO_URI=mongodb://<MONGO_ROOT_USERNAME>:<MONGO_ROOT_PASSWORD>@127.0.0.1:27017/cyberwatch?authSource=admin
REDIS_URL=redis://:<REDIS_PASSWORD>@127.0.0.1:6379
```

Then start the databases and the API:

```bash
docker compose up -d mongodb redis
npm start
```

The API is available at **`http://localhost:3000`**.

### 4. Create the first L3 analyst

`POST /register` requires an L3 session, so the first administrator is created with the seed script. It is idempotent: re-running it skips an existing user.

```bash
docker compose exec backend npm run seed:admin   # Docker
npm run seed:admin                               # local Node.js
```

Further analysts are created by an L3 through `POST /v1/cyberwatch/register`.

---

## Usage Walkthrough (curl)

Every state-changing request that uses a session cookie needs an **`x-csrf-token`** header. Fetch a token from `/csrf-token`, and **fetch a fresh one after logging in**: tokens are tied to your IP before login and to your session afterwards.

The examples below use bash and [`jq`](https://jqlang.org/). On Windows, run them in Git Bash, or import the ready-made **Insomnia collection** (`CyberWatch.insomnia.json`), which handles CSRF tokens and cookies automatically.

```bash
API=http://localhost:5500/v1/cyberwatch
JAR=cookies.txt
csrf() { curl -s -c $JAR -b $JAR $API/csrf-token | jq -r .csrfToken; }
```

**Log in** (as the seeded L3):

```bash
curl -s -c $JAR -b $JAR -X POST $API/login \
  -H "Content-Type: application/json" -H "x-csrf-token: $(csrf)" \
  -d '{"username": "<SEED_ADMIN_USERNAME>", "password": "<SEED_ADMIN_PASSWORD>"}'
```

**Create an ingestion API key** (L3 only):

```bash
curl -s -c $JAR -b $JAR -X POST $API/admin/api-keys \
  -H "Content-Type: application/json" -H "x-csrf-token: $(csrf)" \
  -d '{"consumer_name": "Winlogbeat - DC01"}'
```

> [!IMPORTANT]
> Save the returned `key` immediately. Only its hash is stored, so it is never shown again.

**Send a test log** (API-key requests need no cookie or CSRF token):

```bash
curl -s -X POST $API/logs \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer cw_live_YOUR_KEY_HERE" \
  -d '{
    "host": {"hostname": "WIN-WKS07", "ip": ["10.0.0.57"]},
    "event": {"code": "4688"},
    "process": {"command_line": "powershell.exe -nop -w hidden -enc SQBFAFgA"},
    "message": "A new process has been created."
  }'
```

Custom agents can send native JSON instead. `command_line` is optional, but the PowerShell and shadow-copy rules need it:

```json
{
  "hostname": "pc-01",
  "ip_address": "10.0.0.5",
  "event_type": "Process_Creation",
  "message": "Process started",
  "severity": "High",
  "command_line": "powershell.exe -enc SQBFAFgA"
}
```

**See the incident** opened by the T1059.001 rule:

```bash
curl -s -b $JAR $API/incidents | jq '.[0] | {title, rule_id, severity, status, due_at}'
```

---

## API Endpoints

All routes are prefixed with `/v1/cyberwatch` unless noted. "Session" means a valid `sid` cookie; mutating session requests also need `x-csrf-token`.

### System

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/health` *(no prefix)* | None | MongoDB/Redis status (200 ok, 503 degraded) |
| `GET` | `/api-docs` *(no prefix)* | None | Swagger UI (`/api-docs.json` for the raw spec) |
| `GET` | `/csrf-token` | None | Issue a CSRF token and cookie |

### Authentication

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/login` | None (rate-limited, CSRF) | Authenticate; sets the HttpOnly `sid` session cookie (8 h) |
| `POST` | `/logout` | CSRF | Delete the Redis session and clear the cookie |
| `GET`  | `/me` | Session | Current analyst identity and role |
| `POST` | `/register` | Session (L3) | Provision a new analyst (`L1`, `L2` or `L3`) |

### Logs

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/logs` | API key | Ingest a log (Winlogbeat, CEF or native JSON) |
| `GET`  | `/logs` | Session (L1+) | Latest 100 logs with asset details |

### Incidents

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET`    | `/incidents` | Session (L1+) | List all incidents |
| `GET`    | `/incidents/:id` | Session (L1+) | Get one incident |
| `POST`   | `/incidents` | Session (L1+) | Create a manual incident (`title`, `description`, `severity`, `tags`) |
| `PATCH`  | `/incidents/:id` | Session (L2+) | Update the `status` (send `__v` for conflict detection) |
| `PUT`    | `/incidents/:id/escalate` | Session (L2+) | Escalate with an `escalation_reason` |
| `DELETE` | `/incidents/:id` | Session (L3) | Permanently delete |

### Admin: API keys

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST`   | `/admin/api-keys` | Session (L3) | Generate a key (raw value returned once) |
| `GET`    | `/admin/api-keys` | Session (L3) | List active keys (metadata only, never hashes) |
| `DELETE` | `/admin/api-keys/:id` | Session (L3) | Revoke a key and evict it from the Redis cache |

### Assets

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/assets` | Session (L1+) | List all discovered assets |

---

## Incident Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Open
    Open --> InProgress: In Progress
    Open --> Escalated
    Open --> Resolved
    InProgress --> Escalated
    InProgress --> Resolved
    Escalated --> InProgress: In Progress
    Escalated --> Resolved
    Resolved --> [*]
```

Once a ticket is `Resolved`, a new attack on the same asset opens a **new** ticket instead of reopening the old one.

---

## Testing

```bash
npm test                                   # all suites (Jest, run in band)
npm run test:coverage                      # all suites + coverage thresholds (as in CI)
npx jest tests/unit --verbose              # unit tests only
npx jest tests/integration --verbose       # integration tests only
npm run lint                               # ESLint
npm run format:check                       # Prettier (fix with: npm run format)
```

| Suite | What it covers |
|-------|----------------|
| `unit/env.test.js` | Environment validation, defaults and `ORIGIN` parsing |
| `unit/ingestion.test.js` | Winlogbeat / CEF / JSON normalization, hostname resolution, severity mapping |
| `unit/correlation.test.js` | Sliding-window thresholds, regex rules, window expiry (fake timers) |
| `unit/incidentService.test.js` | Deduplication under concurrency, optimistic locking, status rules, SLA |
| `integration/cyberwatch.e2e.test.js` | Auth, RBAC, CSRF, API keys, ingestion → incident, lifecycle, logout |
| `integration/redis.test.js` | Health, API-key caching and eviction, Lua window reset, login rate limit |

**Every suite needs Redis**, because the shared setup connects to it. The tests use database index `REDIS_TEST_DB` (default `1`) and flush it. Jest doesn't read `.env`, so pass the Redis password yourself:

```bash
docker compose up -d redis
REDIS_URL=redis://:<REDIS_PASSWORD>@127.0.0.1:6379 npm test
```

In PowerShell:

```powershell
$env:REDIS_URL = 'redis://:<REDIS_PASSWORD>@127.0.0.1:6379'; npm test
```

MongoDB runs in memory through `mongodb-memory-server`. The first run downloads its binary, and later runs use the cache.

**Load testing** with [k6](https://k6.io/) needs an existing L3 analyst, such as the seeded admin:

```bash
k6 run -e BASE_URL=http://localhost:5500 -e ADMIN_USER=<username> -e ADMIN_PASS=<password> tests/load/cyberwatch.k6.js
```

---

## CI/CD

The GitLab pipeline (`.gitlab-ci.yml`) runs on every push. The image is only built if all the `test` stage jobs pass:

| Stage | Job | When | What |
|-------|-----|------|------|
| `test` | `test` | Every branch, merge request and tag | `npm run test:coverage` on `node:26` with a Redis service; fails below the coverage thresholds |
| `test` | `lint` | Every branch, merge request and tag | `npm run lint` and `npm run format:check` |
| `test` | `audit` | Every branch and tag | `npm audit` on production dependencies; fails on high or critical vulnerabilities |
| `build` | `build_image` | `main` and `vX.Y.Z` tags | Builds and pushes the image to Docker Hub |

Image tags: `main-<short-sha>` for commits on `main`; `X.Y.Z` and `latest` for `vX.Y.Z` git tags. The pipeline needs `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (masked) as CI/CD variables.

---

## Logstash / Winlogbeat Integration

`logstash/logstash.conf` accepts Winlogbeat events on port **5044** and forwards each one to the API:

```
Winlogbeat (endpoint) ──▶ Logstash :5044 ──▶ POST /v1/cyberwatch/logs
```

The Logstash container reads the key from the `CYBERWATCH_API_KEY` environment variable, so you don't need to edit the config file:

1. Start the stack and create an API key (see the walkthrough above).
2. Put it in `.env` as `CYBERWATCH_API_KEY=cw_live_…`.
3. Recreate Logstash: `docker compose up -d logstash`.

Windows event IDs mapped by the normalizer: `4625` → `Auth_Failure`, `4688` / `4104` → `Process_Creation` (command line or PowerShell script block), `1102` → `Audit_Log_Cleared`. CEF events whose name or signature contains *deny / drop / block* become `Firewall_Deny`.

---

## Documentation

- [`docs/arch/`](docs/arch/README.md): architecture views (context, functional, information, concurrency) and their diagrams
- [`CYBERWATCH_TECHNICAL_ANALYSIS.md`](CYBERWATCH_TECHNICAL_ANALYSIS.md): in-depth architecture review and findings
- [`ROADMAP2.md`](ROADMAP2.md): milestones from build to maintenance, with current status
- [`CHANGELOG.md`](CHANGELOG.md): notable changes
- [`CyberWatch.insomnia.json`](CyberWatch.insomnia.json): an Insomnia collection covering every endpoint
- `/api-docs`: interactive OpenAPI documentation on a running instance

---

## Contributing

1. Create a feature branch: `git checkout -b feature/my-feature`
2. Commit using [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `test:`, `docs:` …)
3. Push and open a **merge request** against `main`
4. Run `npm run lint` and `npm run format:check`, and add tests for new behaviour
5. Make sure the pipeline is green

---

## License

This project is licensed under the ISC License.

---

## Maintainer

Built by **darkvai**. Report bugs, questions or feature requests via [GitLab Issues](https://gitlab.com/darkvai/cyberwatch-api/-/issues).
