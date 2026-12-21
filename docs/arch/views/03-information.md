# Information view

The information view describes the data CyberWatch stores, how it is structured, who owns it, how it
changes over time, and how long it is kept. It builds on the elements of the
[functional view](02-functional.md).

CyberWatch keeps two kinds of data:

- **Persistent data** in MongoDB: analysts, API keys, assets, log events and incidents.
- **Short-lived data** in Redis: sessions, a cache, rate-limit counters and correlation windows. All of
  it expires on its own, and losing it loses no record.

## Entity–relationship diagram

![Entity-relationship diagram](img/information-er.drawio.svg)

Every collection also has `createdAt` and `updatedAt`, added automatically. API keys are not linked to
any other entity: a log event does not record which key sent it.

## Entities

### Analyst

An SOC team member. `username` is unique. The password is stored only as a bcrypt hash, and the field
is excluded from every query unless explicitly requested (`select: false`), so it can't leak through
an API response. A new analyst is L1 unless the L3 who registers them chooses another role. Analysts
are never deleted.

### API key

A credential for a machine that sends logs. The full key (`cw_live_…`) is shown once, when it is
created, and never stored: only its SHA-256 hash is kept, with the first 16 characters to help
recognise it. Revoking a key sets `revoked_at`; the record is kept for audit. Lookups use an index on
`key_hash`, limited to active keys.

### Asset

A host that has sent at least one log. It is created automatically, never by hand, and identified by
its **hostname, in lower case** (unique). The IP address is updated with each log, so it always holds
the last known address. `criticality` is always `Medium` today: nothing in the API changes it.

### Log event

One normalized log, whatever its original format (Winlogbeat, CEF or JSON). It belongs to one asset.
`command_line` is only stored when the log has one. **Log events are deleted automatically 7 days
after they are created**, by a MongoDB TTL index.

### Incident

A security problem for analysts to handle. It is created in two ways:

| Origin         | Created by                                 | Fields set                                                                 |
| -------------- | ------------------------------------------ | -------------------------------------------------------------------------- |
| **Correlation** | Incident management, when a rule fires     | `rule_id`, `asset_id`, `related_logs`, severity and `assigned_tier` from the rule, MITRE tag |
| **Manual**     | An analyst (`POST /incidents`)             | `analyst_id`, title, description, severity, tags; `assigned_tier` defaults to L1 |

The `__v` field is the incident's version number. It goes up with every save, and a status update can
use it to detect that someone else changed the incident first (see the
[concurrency view](04-concurrency.md)).

## Information ownership

Each piece of data has a single owner: the only functional element that creates or changes it.

| Data           | Owner (writes)       | Readers                                  |
| -------------- | -------------------- | ---------------------------------------- |
| Analysts       | Identity & access    | Identity & access, Incident management (names on incidents) |
| API keys       | Identity & access    | Identity & access (key checks)           |
| Assets         | Asset inventory      | Log ingestion, Incident management (host details on incidents) |
| Log events     | Log ingestion        | Log ingestion (`GET /logs`), Correlation engine (the event being evaluated) |
| Incidents      | Incident management  | Incident management                      |
| Sessions, API-key cache, login limits | Identity & access | Request security                 |
| Correlation windows | Correlation engine | Correlation engine                     |

## Information flow: from a log to an incident

The same fact changes form four times on its way through the system:

| Step | Form                     | Where                       | Example                                                                     |
| ---- | ------------------------ | --------------------------- | --------------------------------------------------------------------------- |
| 1    | **Raw log**              | Request body                | Winlogbeat JSON with `winlog.event_id: 4625`                               |
| 2    | **Normalized event**     | Memory                      | `{ hostname, ip_address, event_type: "Auth_Failure", severity, … }`        |
| 3    | **Log event** + **asset** | MongoDB                     | A `logEvent` document linked to the asset `hr-pc`                          |
| 4    | **Window entry**         | Redis `cw:win:<rule>:<asset>` | The log event's id, scored by its arrival time                            |
| 5    | **Incident**             | MongoDB                     | `[T1110] Brute Force Authentication Attempt on hr-pc`, with the ids of the 5 log events |

Single-event rules skip step 4. When an open incident already exists for the same rule and host,
step 5 updates it instead: `alert_count` goes up, the new log ids are added to `related_logs`, and
`last_seen` is updated.

## Incident lifecycle

![Incident lifecycle](img/incident-lifecycle.drawio.svg)

- **Resolved is final.** A new alert for the same rule and host after that opens a **new** incident.
- Escalating (`PUT /incidents/:id/escalate`) moves the incident to Escalated and records a reason.
  It follows the same transitions.
- **Flagged can't be reached today.** It is a valid status, and the rules say where a Flagged incident
  may go, but no transition leads to it and new incidents always start as Open.

### Response deadline (SLA)

When an incident is created, `due_at` is set from its severity. It is not recalculated afterwards.

| Severity | Deadline after creation |
| -------- | ----------------------- |
| Critical | 1 hour                  |
| High     | 4 hours                 |
| Medium   | 24 hours                |
| Low      | 48 hours                |

## Short-lived data in Redis

| Key                          | Contents                                          | Lifetime                                   | Owner              |
| ---------------------------- | ------------------------------------------------- | ------------------------------------------ | ------------------ |
| `cw:session:<id>`            | Analyst id, username and role                     | 8 hours; deleted at logout                  | Identity & access  |
| `cw:apikey:<hash>`           | Key metadata (never the key or its hash value)    | 5 minutes; deleted when the key is revoked  | Identity & access  |
| `cw:rl:login:<ip>`           | Login attempt counter                             | 15 minutes                                  | Identity & access  |
| `cw:win:<rule>:<asset>`      | Sorted set of log-event ids, scored by time       | The rule's window (1 or 2 minutes) after the last event; deleted when the rule fires | Correlation engine |

Redis is configured with `noeviction`: when it is full it refuses new writes rather than deleting keys
on its own, so a session or a window is never lost silently.

## Retention

| Data               | Kept                                                   |
| ------------------ | ------------------------------------------------------ |
| Log events         | **7 days**, then deleted automatically                 |
| Incidents          | Until an L3 deletes them                               |
| Assets, analysts   | Forever: there is no way to delete them                |
| API keys           | Forever; revoked keys stay, marked with `revoked_at`   |
| Redis data         | See the table above                                    |

## Sensitive data

| Data                | Protection                                                                     |
| ------------------- | ------------------------------------------------------------------------------ |
| Passwords           | bcrypt hash only, never returned by the API                                    |
| API keys            | SHA-256 hash only; the key is shown once                                       |
| Session ids         | Random 32 bytes, in an `HttpOnly` cookie                                       |
| Command lines       | Stored as received. They can contain secrets (a password typed on a command line), so access to `/logs` and `/incidents` is limited to analysts |

## Known data issues

1. **Incidents outlive their evidence.** `related_logs` keeps the ids of log events that are deleted
   after 7 days, so an incident older than a week points to log events that no longer exist.
2. **Two references use a model name that doesn't exist.** `related_logs` and `log_id` refer to
   `LogEvent`, but the model is registered as `logEvent`. It has no effect today, because `log_id` is
   never set and `related_logs` is never populated, but populating either would fail.
3. **Unused or fixed fields.** `log_id` is never set, `criticality` is always `Medium`, and the
   `Flagged` status can't be reached.
4. **Severity is only checked on the way in.** For log events, Zod checks the severity at ingestion,
   but the model itself would accept any value. For incidents, the model enforces the list.
