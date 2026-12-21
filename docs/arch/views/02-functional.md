# Functional view

The functional view opens the CyberWatch box from the [context view](01-context.md). It shows the
functional elements of the system, the responsibility of each one, the interfaces they provide, and
the connectors between them.

The elements are grouped by **what they do**, not by code layer. How the code is organised in folders
(routes, controllers, services, models) belongs to the development view.

## Functional diagram

![Functional diagram of CyberWatch](img/functional.drawio.svg)

Solid arrows are requests or calls; dashed arrows are reads and writes to a data store. MongoDB and
Redis are inside the system boundary, as decided in the context view.

## Functional elements

### Request security

**Responsibility:** check every request before it reaches another element, and reject it if needed.

It runs, in this order, for every request under `/v1/cyberwatch` ([app.js](../../../app.js)):

1. JSON body parsing, then **CORS**: only the frontends listed in `ORIGIN` may call the API from a
   browser.
2. **CSRF** (double-submit cookie): every request that changes something needs a valid token, except
   `POST /logs` sent with a `Bearer cw_live_…` API key.
3. **Authentication**, per route: a session cookie `sid` for analysts, or an API key for machines.
4. **Authorization (RBAC)**: the analyst's role (L1, L2, L3) must be allowed for the route.
5. **Input validation** with Zod schemas, before any controller runs.
6. **Rate limits** on login and on the API-key routes.

| Provides                                       | Code                                                                                  |
| ---------------------------------------------- | ------------------------------------------------------------------------------------- |
| The public API under `/v1/cyberwatch`          | `app.js`, `middleware/csrf.js`, `authMiddleware.js`, `apiAuth.js`, `inputValidation.js`, `logValidations.js`, `validators/inputSchemas.js` |

It owns no data. To check a session or an API key it relies on **Identity & access** (see the
modelling note at the end).

### Identity & access

**Responsibility:** who is calling, and what they are allowed to do.

- **Login and logout.** Checks the password with bcrypt, then creates a session in Redis
  (`cw:session:<id>`) that lasts 8 hours, one shift. Logout deletes it.
- **Analyst accounts.** An L3 registers new analysts (`POST /register`).
- **API keys.** An L3 creates, lists and revokes keys. A key is shown once, and only its SHA-256 hash
  is stored. Valid keys are cached in Redis for 5 minutes (`cw:apikey:<hash>`); revoking a key also
  removes it from the cache.

| Provides                                                                 | Data                                                   | Code                                                                     |
| ------------------------------------------------------------------------ | ------------------------------------------------------ | ------------------------------------------------------------------------ |
| `/login`, `/logout`, `/me`, `/register`, `/admin/api-keys`; session and API-key checks for Request security | MongoDB: analysts, API keys. Redis: sessions, API-key cache, login rate limit | `authController`/`authService`, `analystController`/`analystService`, `apiKeyController`/`apiKeyService` |

### Log ingestion

**Responsibility:** turn incoming logs into stored log events, then hand them to correlation.

1. **Normalize** the payload into one event model. Three formats are recognised: Winlogbeat (by
   event code), CEF (`raw` starting with `CEF:`) and native JSON. Severities are mapped to Low,
   Medium, High or Critical.
2. **Validate** the normalized event (hostname, IP address, event type, severity). An invalid log is
   rejected with `400`.
3. Ask **Asset inventory** for the host's asset.
4. **Store** the log event in MongoDB.
5. Call the **Correlation engine** with the stored event, and wait for it.

It also lists log events for analysts (`GET /logs`).

| Provides                              | Data                   | Code                                                                    |
| ------------------------------------- | ---------------------- | ----------------------------------------------------------------------- |
| `POST /logs` (machines), `GET /logs` (analysts) | MongoDB: log events | `logsRouter`, `logValidations`, `logController`, `logsIngestionService` |

### Asset inventory

**Responsibility:** know every host that sends logs.

A host is registered automatically the first time one of its logs arrives, by hostname (lower-cased),
with a default criticality of Medium. The registration is an atomic upsert, so two first logs from
the same host at the same time still create only one asset.

| Provides                                                     | Data              | Code                                                   |
| ------------------------------------------------------------ | ----------------- | ------------------------------------------------------ |
| `GET /assets` (analysts); asset registration for Log ingestion | MongoDB: assets | `assetRouter`, `assetController`, `assetService`       |

### Correlation engine

**Responsibility:** decide whether a log event, alone or with recent ones, is an attack.

- The rules are configuration ([correlationRules.js](../../../src/config/correlationRules.js)): an
  event type to match, an optional pattern on the command line, a threshold and a time window. There
  are five rules: T1110, T1059.001, T1046, T1070.001 and T1490.
- **Single-event rules** (threshold 1) open an incident immediately, without using Redis.
- **Threshold rules** count events per rule and per host in a **sliding window**: a Redis sorted set
  `cw:win:<rule>:<asset>`, updated by a Lua script. The script removes expired events, adds the new
  one, counts them, and clears the window when the threshold is reached. Because Redis runs a Lua
  script in one step, two logs arriving together can't both miss, or both fire, the threshold.
- When a rule fires, it asks **Incident management** to open or update an incident.

| Provides                                    | Data                                  | Code                                                                    |
| ------------------------------------------- | ------------------------------------- | ----------------------------------------------------------------------- |
| `evaluate(log, asset, hostname)` for Log ingestion | Redis: correlation windows `cw:win:*` | `correlationEngine`, `config/correlationRules.js`, Lua script in `config/redis.js` |

### Incident management

**Responsibility:** the life of an incident, from detection to resolution.

- **Deduplication.** If the same rule fires again on the same host while its incident is still open
  (Open, In Progress or Escalated), the incident's `alert_count` goes up instead of a new incident
  being created. A partial unique index in MongoDB guarantees there is never more than one open
  incident per host and rule, even under concurrent alerts.
- **Status state machine.** Only these transitions are allowed:

  | From        | To                                 |
  | ----------- | ---------------------------------- |
  | Open        | In Progress, Escalated, Resolved   |
  | In Progress | Escalated, Resolved                |
  | Escalated   | In Progress, Resolved              |
  | Flagged     | Open, Resolved                     |
  | Resolved    | none: it is final                  |

- **Escalation** follows the same state machine and records a reason.
- **Concurrency control.** A status update can send the incident's version (`__v`). If someone else
  changed the incident in the meantime, the update is refused with `409` instead of overwriting their
  change.
- Manual incidents can also be created by any analyst. Only L3 can delete one.

| Provides                                                                      | Data                | Code                                                      |
| ----------------------------------------------------------------------------- | ------------------- | --------------------------------------------------------- |
| `/incidents` (analysts); `createOrDedupeSystemIncident()` for the Correlation engine | MongoDB: incidents | `incidentRouter`, `incidentController`, `incidentService` |

## Data stores

| Store   | Contents                                                                                             | Used by                                                           |
| ------- | ---------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| MongoDB | Analysts, API keys (hashes only), assets, log events, incidents                                      | Identity & access, Log ingestion, Asset inventory, Incident management |
| Redis   | Sessions `cw:session:*` (8 h), API-key cache `cw:apikey:*` (5 min), login rate limit `cw:rl:login:*`, correlation windows `cw:win:*` | Identity & access, Correlation engine (and Request security, see below) |

## Main interaction: from a log to an incident

![From a log to an incident](img/log-to-incident.drawio.svg)

## Design notes

These are consequences of the current design, worth knowing before changing it.

1. **Correlation is synchronous.** `POST /logs` returns `201` only after correlation has finished, so
   correlation time is part of ingestion time. If correlation throws an error, the error is only
   logged: the log event is saved, but no incident is created and nobody is alerted.
2. **The `__v` check is optional.** A status update that does not send `__v` skips the version check,
   so the last write wins. The state machine is still enforced.
3. **When Redis is down**, the elements behave differently:

   | Element             | Behaviour                                                                          |
   | ------------------- | ---------------------------------------------------------------------------------- |
   | Identity & access   | Login and every session check answer `503`: analysts can't work.                   |
   | API-key check       | Falls back to MongoDB: log ingestion keeps working.                                |
   | Correlation engine  | Falls back to an in-memory window. It works, but is local to one API instance and lost on restart. |
   | `/health`           | Answers `503` with `redis: down`.                                                  |

4. **The two rate limiters are stored differently.** The login limiter keeps its counters in Redis, so
   they are shared by every API instance. The `/admin/api-keys` limiter keeps them in memory, so each
   instance counts separately.
5. **`apiKeyController` reads the `ApiKey` model directly**, where every other controller goes through
   its service. It is a small break in the layering, without functional impact.

## Modelling simplifications

- **Request security has no arrow to Redis.** In the code, the session check reads Redis directly
  (`authMiddleware.js`) and the login limiter stores its counters there. Functionally, sessions and
  keys belong to Identity & access, so the diagram shows Request security relying on it.
- **`/health` and `/api-docs` are not shown.** They sit outside Request security (no CORS, CSRF or
  authentication): `/health` reports whether MongoDB and Redis are reachable, and `/api-docs` serves
  the Swagger documentation.
