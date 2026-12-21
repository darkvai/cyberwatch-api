# CyberWatch architecture

CyberWatch is the backend of a security operations centre (SOC). It receives security logs from
Windows endpoints, firewalls and custom agents, detects attacks with MITRE ATT&CK correlation rules,
and lets a tiered team of analysts (L1, L2, L3) investigate and resolve the resulting incidents.

This folder describes **how CyberWatch is built and why**. It follows the **viewpoints and
perspectives** model of Rozanski & Woods: each *view* describes the system from one angle, and each
view exists because a stakeholder has a question it answers. For installation, configuration and the
list of endpoints, see the [project README](../../README.md) and Swagger at `/api-docs`.

![Functional diagram of CyberWatch](views/img/functional.drawio.svg)

## Stakeholders and their concerns

| Stakeholder                     | Their questions                                                                                   | Views that answer them         |
| ------------------------------- | ------------------------------------------------------------------------------------------------- | ------------------------------ |
| **SOC analyst (L1, L2)**        | Are attacks detected quickly? Do I see each attack once, not ten times? Can a colleague overwrite my change? | Functional, Information, Concurrency |
| **SOC lead (L3)**               | Who can do what? How do I add an analyst or give a machine access? How long do we keep evidence? | Context, Functional, Information |
| **Log source owner**            | Which formats are accepted? How does my agent authenticate?                                        | Context                        |
| **Developer**                   | Where does a request go? Where do I add a detection rule? What breaks if two requests run at once? | Functional, Information, Concurrency |
| **System administrator (ops)**  | What does it depend on? What happens if Redis goes down? Can I run more than one instance?        | Context, Concurrency           |
| **Assessor** (teacher, security auditor) | Are the boundaries, data and trade-offs understood and justified?                       | All views                      |

## Views

| #  | View                                           | Answers                                                                          | Diagrams                                              | Status  |
| -- | ---------------------------------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------- | ------- |
| 1  | [Context](views/01-context.md)                 | What CyberWatch does and doesn't do; who and what it talks to, and how            | Context diagram                                       | Done    |
| 2  | [Functional](views/02-functional.md)           | Its six functional elements, their responsibilities, and how a log becomes an incident | Component diagram, log-to-incident sequence     | Done    |
| 3  | [Information](views/03-information.md)         | The data it stores, who owns it, how incidents change state, how long data is kept | ER diagram, incident state diagram                  | Done    |
| 4  | [Concurrency](views/04-concurrency.md)         | What runs at the same time, and how shared data stays correct                     | Process structure, two race sequences                | Done    |
| 5  | Deployment                                     | What runs where: containers, ports, networks, images, configuration              | —                                                     | Planned |
| 6  | Development                                    | How the code is organised, built, tested and released                            | —                                                     | Planned |
| 7  | Operational                                    | How it is installed, monitored, upgraded and recovered                           | —                                                     | Planned |

**Reading order:** start with the context view, then the functional view. The information and
concurrency views can be read in any order after that.

## Perspectives

A perspective is a quality that cuts across every view. They are planned as separate documents; until
then, each view already notes what concerns it.

| Perspective                  | Where it already appears                                                                      |
| ---------------------------- | --------------------------------------------------------------------------------------------- |
| **Security**                 | Context (two kinds of clients), Functional (Request security), Information (sensitive data)   |
| **Availability & resilience** | Functional (behaviour when Redis is down), Concurrency (startup, shutdown, fallbacks)         |
| **Performance & scalability** | Concurrency (synchronous ingestion, running several instances); load tests in `tests/load`    |

## Key design decisions

The decisions that shape CyberWatch most, and where each one is explained:

| Decision                                                                                      | Explained in                   |
| --------------------------------------------------------------------------------------------- | ------------------------------ |
| Redis-backed sessions for analysts, hashed API keys for machines                              | Functional, Information        |
| CSRF protection on every change, except log ingestion with an API key                         | Context, Functional            |
| Correlation over a sliding time window, kept atomic with a Redis Lua script                   | Functional, Concurrency        |
| At most one open incident per host and rule, guaranteed by a partial unique index              | Information, Concurrency       |
| Optimistic concurrency on incident updates (`__v`, `409 Conflict`)                             | Information, Concurrency       |
| Correlation runs inside the ingestion request, with no queue                                  | Functional, Concurrency        |
| Log events kept for 7 days                                                                    | Information                    |

They will be recorded as architecture decision records (ADRs) in `adr/`.

## Known issues found while documenting

Writing these views brought up a few problems. None blocks normal use; they are listed in the view
where they belong.

- Incidents keep references to log events that are deleted after 7 days. ([Information](views/03-information.md#known-data-issues))
- Two incident fields reference a model name (`LogEvent`) that doesn't match the registered one (`logEvent`). ([Information](views/03-information.md#known-data-issues))
- The `Flagged` status can't be reached. ([Information](views/03-information.md#incident-lifecycle))
- A correlation error is only logged: the log is saved, but no incident is created. ([Functional](views/02-functional.md#design-notes))
- Express doesn't trust a reverse proxy, which would merge every user's login attempts behind a load balancer. ([Concurrency](views/04-concurrency.md#running-several-api-instances))

## Conventions

- **Diagrams** are editable draw.io files (`.drawio.svg`) in [`views/img/`](views/img/). They display
  as images on GitLab and GitHub, and open for editing with draw.io (desktop or the VS Code
  extension). Edit a diagram there and save it under the same name.
- **Notation:** context diagram in the course style (people on the left, «external» systems on the
  right); UML for components, sequences and states; crow's-foot notation for the ER diagram.
- **Language:** each view uses the names found in the code (`event_type`, `__v`, `cw:session:*`) so
  that a reader can search for them.
