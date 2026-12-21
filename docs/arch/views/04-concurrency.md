# Concurrency view

The concurrency view describes what runs at the same time in CyberWatch, which data several requests
can change together, and how the system keeps that data correct. It also covers startup, shutdown, and
what changes when more than one API instance runs.

Concurrency matters here because CyberWatch receives bursts of logs: several logs from the same host
can arrive in the same millisecond, and the same rule can fire twice at once.

## Process structure

![Process structure](img/process-structure.drawio.svg)

| Process                 | Concurrency inside it                                                                                      |
| ----------------------- | ---------------------------------------------------------------------------------------------------------- |
| **Node.js** (`server.js`) | One thread runs all JavaScript. Requests are interleaved: a request runs until it waits for MongoDB, Redis or bcrypt, then another one runs. bcrypt runs on the libuv thread pool so that logins don't block other requests. |
| **MongoDB**             | Handles many operations at once. Each single-document operation is atomic. A background task deletes log events older than 7 days, about once a minute. |
| **Redis**               | Runs one command at a time, and a Lua script as one command. Keys expire on their own.                      |

### Consequence of the event loop

JavaScript code **between two `await`s can't be interrupted** by another request. Code that reads a
value, awaits something, then writes the value back **can** be interleaved with another request. All
the races below come from that second case, and from several API instances sharing the same data.

## Shared data and how it is protected

| Shared data                   | Race to avoid                                                                 | Protection                                                                                                   | Tested by |
| ----------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | --------- |
| **Correlation window** (Redis) | Two logs read the count 4 at the same time: both miss the threshold of 5, or both fire it | A **Lua script** prunes, adds, counts and clears the window in one Redis command                              | Unit tests (window behaviour), k6 (bursts) |
| **Open incident** (MongoDB)   | The same rule fires twice at once on one host: two incidents are created      | Atomic `findOneAndUpdate` with `$inc`; a **partial unique index** on (asset, rule) while open; on a duplicate-key error (`11000`), retry as an update | k6 deduplication check |
| **Asset** (MongoDB)           | Ten first logs from a new host: ten assets created                            | Atomic **upsert** on a **unique** hostname; on `11000`, retry                                                  | e2e test F9 (10 parallel calls → 1 asset) |
| **Incident status** (MongoDB) | Two analysts change the same incident: the second overwrites the first         | **Optimistic concurrency** with the version field `__v` (see below)                                           | e2e test (2 parallel PATCHes → one `200`, one `409`) |
| **Session** (Redis)           | —                                                                             | One key per session, written once at login, deleted at logout: nothing to coordinate                         | — |
| **Login rate limit** (Redis)  | Two attempts counted as one                                                   | Atomic Redis counters, shared by every API instance                                                           | — |

### Correlation window: why a Lua script

Without the script, counting would take several Redis commands, and two logs could interleave between
them:

![Correlation window race, with and without Lua](img/lua-window-race.drawio.svg)

### Incident status: two layers of protection

![Two status updates on the same incident](img/incident-version-conflict.drawio.svg)

1. **The client's version.** If the request sends `__v` and it differs from the stored version, the
   service answers `409` straight away. This catches an analyst acting on an **old screen**.
2. **The save itself.** The incident schema has `optimisticConcurrency`, so `save()` only writes if
   the version hasn't changed since the incident was loaded. This catches two requests that **passed
   layer 1 together**, as above. Escalation (`PUT /escalate`) has this layer too.

Layer 1 is optional: a request without `__v` skips it, so an analyst working from an old screen can
overwrite a change they never saw. Layer 2 always applies.

## Races that are accepted

| Situation | What happens | Why it is accepted |
| --------- | ------------ | ------------------ |
| An analyst resolves an incident while a new alert for it arrives | If the alert arrives first, it is added to the incident just before it is resolved. If it arrives after, it opens a new incident | Either way the alert is recorded: nothing is lost |
| A correlation update and a status change on the same incident | Both are kept: the correlation uses atomic operators, and `save()` only writes the fields that changed (the status) | No lost update |
| An API key is checked while it is being revoked | The check can read the key just before the revocation and put it back in the cache just after, so the key keeps working for up to 5 minutes | Very narrow window, bounded by the cache's 5-minute lifetime |
| Redis is down | Correlation falls back to a window held in the process's memory | Detection keeps working, but the window is not shared between instances and is lost on restart |

## Synchronous work inside a request

`POST /logs` does all its work before it answers: asset registration, saving the log event,
correlation and, if a rule fires, the incident update. There is no queue or background worker. This
keeps the design simple and means a `201` always comes after the log has been correlated, but
ingestion is only as fast as its slowest step, and a burst of logs is absorbed by the event loop
rather than by a queue.

## Startup and shutdown

**Startup** ([server.js](../../../server.js)):

1. Connect to MongoDB. If it fails, the process exits, and Docker restarts it.
2. Start listening for requests.
3. Redis connects in the background, retrying on its own. Until it is ready, logins and session checks
   answer `503`, correlation uses the in-memory fallback, and `/health` answers `503`.

In Docker Compose, the API only starts once MongoDB and Redis report healthy.

**Shutdown** on `SIGTERM` (`docker stop`) or `SIGINT` (Ctrl+C):

1. Stop accepting new connections and let requests in progress finish.
2. Disconnect from MongoDB, then close Redis.
3. If it takes more than 10 seconds, exit anyway.

## Running several API instances

Most shared data lives in MongoDB and Redis, so it stays correct with more than one instance:

| Works across instances                                 | Does not                                                                       |
| ------------------------------------------------------ | ------------------------------------------------------------------------------ |
| Sessions, correlation windows, deduplication, asset upserts, version checks, login rate limit | The `/admin/api-keys` rate limit (kept in each process's memory)            |
| CSRF tokens, as long as every instance has the same `CSRF_SECRET` | The in-memory correlation fallback when Redis is down                 |

One more condition, for any deployment behind a load balancer or reverse proxy: Express is not
configured to trust the proxy (`trust proxy`), so it sees the **proxy's** IP address for every
request. The login rate limit would then count everyone's attempts together (5 per 15 minutes for
the whole team), and pre-login CSRF tokens would be bound to the proxy's address.
