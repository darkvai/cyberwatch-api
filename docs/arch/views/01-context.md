# Context view

The context view describes what CyberWatch does, what it does not do, and the people and systems it
interacts with. CyberWatch is shown as a single black box: its internal parts are described in the
[functional view](02-functional.md).

## Scope and responsibilities

CyberWatch is the backend of a security operations centre (SOC). It receives security logs from
machines, detects suspicious activity with MITRE ATT&CK correlation rules, and lets analysts manage
the resulting incidents.

**In scope**

- Receive security logs in three formats (Winlogbeat, CEF, native JSON) and normalize them into one
  event model.
- Register the hosts that send logs as assets, automatically, the first time they are seen.
- Correlate events with five MITRE ATT&CK rules and open incidents:

  | Rule                       | Technique | Triggers on                                      |
  | -------------------------- | --------- | ------------------------------------------------ |
  | Brute force                | T1110     | 5 authentication failures on a host in 2 minutes |
  | Suspicious PowerShell      | T1059.001 | 1 encoded or obfuscated PowerShell command       |
  | Port scan                  | T1046     | 10 firewall denies on a host in 1 minute         |
  | Audit log cleared          | T1070.001 | 1 Windows event 1102                             |
  | Shadow copy deletion       | T1490     | 1 command deleting shadow copies or disabling recovery |

- Deduplicate incidents: a rule that fires again on the same host, while its incident is still open
  (Open, In Progress or Escalated), increases that incident's alert count instead of creating a new
  one.
- Manage the incident lifecycle (status, escalation, deletion) with role-based access for three SOC
  tiers (L1, L2, L3).
- Manage analyst accounts and machine API keys.

**Out of scope**

- **Collecting logs on endpoints.** This is done by agents such as Winlogbeat, and forwarded by
  Logstash.
- **The user interface.** Analysts use a separate frontend, which calls the CyberWatch REST API.
- **Pushing alerts.** CyberWatch sends no e-mails, webhooks or notifications: analysts consult the
  incidents themselves.
- **Responding to attacks.** CyberWatch detects and tracks; it does not block hosts or users.
- **Long-term log storage and search**, as a SIEM would provide.

## Context diagram

![Context diagram of CyberWatch](img/context.drawio.svg)

People are on the left; external systems, marked «external», are on the right. Lines are labelled
with what is exchanged.

## System boundary decisions

- **MongoDB and Redis are inside the system**, so they do not appear in the diagram. They are deployed
  with CyberWatch, store only its data (incidents, assets, logs, sessions, correlation windows), and
  no other system uses them.
- **Logstash is outside the system.** It ships in the same Compose file for convenience, but it is a
  third-party forwarder that CyberWatch neither builds nor depends on: any client holding an API key
  can send logs the same way.
- **The frontend is outside the system.** It is a separate project. CyberWatch only allows it through
  CORS (the `ORIGIN` setting); analysts never call the API directly.

## People (actors)

| Actor               | Role in the code | Interactions with CyberWatch                                                                              |
| ------------------- | ---------------- | --------------------------------------------------------------------------------------------------------- |
| SOC analyst (L1)    | `L1`             | Logs in; views incidents, logs and assets; creates incidents manually.                                    |
| SOC analyst (L2)    | `L2`             | Everything L1 does, plus updating an incident's status (for example resolving it) and escalating it.      |
| SOC lead (L3)       | `L3`             | Everything L2 does, plus deleting incidents, registering analysts, and creating, listing and revoking API keys. |

There is no separate "admin" role: administration is done by L3. The first L3 account is created
with the `seed:admin` script, since `/register` itself requires an L3.

## External systems

| System       | What it sends                                                                                 | Formats recognised                                                                                       |
| ------------ | --------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Logstash     | Windows event logs collected by Winlogbeat on endpoints (received by Logstash on port 5044). | Winlogbeat events 4625 (logon failure), 4688 and 4104 (process / PowerShell), 1102 (audit log cleared) |
| Firewalls    | Firewall events.                                                                              | CEF (`raw` starting with `CEF:`); deny, drop and block events become `Firewall_Deny`                     |
| JSON agents  | Events from custom agents or scripts.                                                         | Native JSON: `hostname`, `ip_address`, `event_type`, `message`, `severity`, `command_line`              |
| Frontend     | Analyst requests.                                                                             | JSON over the REST API                                                                                   |

## Interfaces

All interfaces are HTTP under `/v1/cyberwatch`. The full list of endpoints is in Swagger, at
`/api-docs`.

| Used by                          | Interface                                               | Authentication                                                       | Limits                         |
| -------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------- | ------------------------------ |
| Logstash, firewalls, JSON agents | `POST /logs`                                            | API key: `Authorization: Bearer cw_live_…`. No CSRF token needed.     | —                              |
| Analysts, through the frontend   | `/incidents`, `/assets`, `/logs` (read), `/me`          | Session cookie `sid` and, for any change, a CSRF token. Role checks. | —                              |
| Analysts, through the frontend   | `POST /login`, `POST /logout`, `GET /csrf-token`        | Login: username and password, plus a CSRF token.                     | Login: 5 attempts per 15 min per IP |
| L3/Admin           | `POST /register`, `/admin/api-keys`                     | Session, CSRF token and role `L3`.                                   | API keys: 100 requests per 15 min per IP |
| Docker / monitoring              | `GET /health`                                           | None. Reports whether MongoDB and Redis are reachable.               | —                              |

## Quality concerns raised by the context

- **Security.** The system is exposed to two kinds of clients with different trust: people (sessions,
  CSRF, roles) and machines (API keys, no CSRF). The API-key exemption from CSRF applies only to
  `POST /logs`. See the security perspective.
- **Availability.** Logs arrive continuously and are lost if CyberWatch is down: Logstash retries,
  but direct JSON and CEF senders may not.
- **Performance.** Ingestion is the high-volume interface; the load tests (k6, JMeter) target it.
