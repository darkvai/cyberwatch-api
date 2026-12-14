# CyberWatch Roadmap

Milestones from build to maintenance.

> **Reconstructed on 2026-12-13.** The original roadmap was never committed. This version is rebuilt from the commit history, the [technical analysis](CYBERWATCH_TECHNICAL_ANALYSIS.md) and the code at commit `9d1cac4`. Only M0 is named in the history. The other milestone names, their order and their exit criteria are a proposal.

`F1` to `F20` refer to the findings in [section 15 of the technical analysis](CYBERWATCH_TECHNICAL_ANALYSIS.md#15-consolidated-findings).

| Milestone | Goal | Status |
|---|---|---|
| [Build](#build) | A working SOC backend | ✅ Done |
| [M0](#m0-baseline) | A fresh clone runs without manual fixes | ✅ Done (2026-12-05) |
| [M1](#m1-security-and-correctness) | No known critical or high-severity issues | 🟡 Nearly done |
| [M2](#m2-quality-gates) | CI blocks bad changes | 🟡 Nearly done |
| [M3](#m3-production-hardening) | Safe to operate in production | ⏭️ Next |
| [M4](#m4-scale) | Handles sustained load and large datasets | ⬜ Not started |
| [M5](#m5-detection-maturity) | Better detections, managed without a deploy | ⬜ Not started |
| [M6](#m6-maintenance) | Routine upkeep | ⬜ Not started |

## Next up: v1.0.3

These close out M1 and M2. Details are in each milestone. `**` marks what must still be done before `v1.0.3`.

- [ ] Use the validated `ORIGIN` list in `app.js` **
- [ ] Save `notes` and `assigned_tier` when an incident is updated
- [ ] Limit the CSRF bypass to log ingestion
- [ ] Keep `command_line` from native JSON logs
- [ ] Update the README **
- [ ] Tag `v1.0.3` and update the image in `docker-compose.yaml`, so the Windows hostname fix ships **

---

## Build

*2026-05-07, then 2026-11-11 to 2026-12-04*

- [x] Express, controller, service and model layers
- [x] Log ingestion for Winlogbeat, CEF and native JSON
- [x] Automatic asset discovery
- [x] Analyst roles (L1, L2, L3)
- [x] API keys for log ingestion
- [x] Correlation engine with MITRE ATT&CK rules
- [x] Incident deduplication, SLA deadlines and status rules
- [x] Redis for sessions, correlation windows, API key cache and login limits
- [x] CSRF protection and Zod validation
- [x] OpenAPI docs, Docker Compose stack, Jest and k6 tests

## M0: Baseline

*Completed 2026-12-05, tagged `v1.0.0`*

- [x] Complete `.env.example`
- [x] Admin seed script (`npm run seed:admin`)
- [x] `npm test` runs Jest, and the integration tests handle CSRF (F8)
- [x] GitLab CI runs the tests and pushes images to Docker Hub
- [x] README matches the actual behaviour

## M1: Security and correctness

*Started 2026-12-05*

**Done**

- [x] F1: only L3 analysts can register accounts
- [x] F2: Redis no longer evicts sessions or detection windows
- [x] F3: MongoDB and Redis need passwords; MongoDB is not published and Redis is localhost only
- [x] F4: incident version conflicts return 409
- [x] F5: escalation follows the status rules
- [x] F6: PowerShell script blocks (event 4104) reach the detection rules
- [x] F7: `POST /incidents` is validated
- [x] F9: asset hostnames are unique
- [x] F15: incident titles include the hostname
- [x] Correlation creates incidents in production again (`dffe9fd`, in `v1.0.2`)
- [x] Windows hosts are identified by `host.name` (`9d1cac4`, not released yet)

**Remaining**

- [x] F10: `PATCH /incidents/:id` accepts `notes` and `assigned_tier` but never saves them. `notes` is also missing from the incident model
- [ ] F12: `app.js` passes the raw `ORIGIN` value to CORS, so a comma-separated list doesn't work **
- [x] F13: any request whose `Authorization` header starts with `Bearer cw_live_` skips CSRF on every route
- [x] Native JSON logs lose `command_line` during normalization, so they can't trigger the PowerShell or shadow-copy rules

**Exit criteria:** every item above is closed and has a regression test.

## M2: Quality gates

*Started 2026-12-10*

**Done**

- [x] Environment validated at startup
- [x] ESLint and Prettier, enforced in CI
- [x] `npm audit` in CI for high-severity issues
- [x] Coverage thresholds and a Cobertura report in GitLab
- [x] HTTP-level regression tests for version conflicts and status rules

**Remaining**

- [ ] Release `v1.0.3` **
- [x] Add the `lint` and `audit` jobs to the README's CI/CD table **
- [x] Set the version in `package.json` to match the release (it still says `1.0.0`)
- [x] Pin `mongo:latest` to a specific version **
- [x] Remove the `./mongo-init` mount from `docker-compose.yaml`, or add the missing folder

**Exit criteria:** the pipeline is green on `main`, and the tagged image matches the code and the docs.

## M3: Production hardening

**Operations**

- [x] F17: graceful shutdown
- [ ] F17: central error handler
- [ ] F17: security headers (`helmet`) and `trust proxy`
- [ ] F17: structured logs with request IDs
- [x] Docker health check calls `/health` instead of only opening a TCP connection

**Access control**

- [ ] F11: list and revoke an analyst's sessions, so role changes apply immediately
- [ ] F14: same login response time for unknown usernames
- [ ] F18: enforce API key scopes and save the scopes requested at creation
- [ ] Rate limit ingestion per API key, and store the admin limiter in Redis
- [ ] MFA for L3 analysts

**Evidence and transport**

- [ ] Audit log for logins, status changes, escalations, deletions and API key changes
- [ ] Archive incidents instead of deleting them
- [ ] F16: return related logs with incidents, and keep evidence after the 7-day log expiry
- [ ] TLS for the Beats input on port 5044

**Exit criteria:** every privileged action is traceable, and access can be revoked immediately. Suggested release: `v1.1.0`.

## M4: Scale

- [ ] Pagination and filters on incidents, assets and logs
- [ ] Indexes for incident status and date, and for logs by asset and date
- [ ] Batch ingestion (Logstash `json_batch` and `insertMany`)
- [ ] Correlation in a background queue, so it doesn't slow down ingestion
- [ ] Cache asset lookups instead of writing to MongoDB for every log
- [ ] Run k6 against several API replicas

**Exit criteria:** the k6 thresholds (p95 under 150 ms, errors under 1%) still hold at an agreed higher load. Suggested release: `v1.2.0`.

## M5: Detection maturity

- [ ] F19: use event time instead of arrival time for correlation windows
- [ ] F19: correlate by user and source IP, to catch password spraying and wider scans
- [ ] Store rules as data, with enable, disable and versioning
- [ ] Suppression lists for known false positives
- [ ] Support a subset of Sigma rules
- [ ] F20: give the `Flagged` status a purpose or remove it

**Exit criteria:** a rule can be added, tuned or disabled without a deploy. Suggested release: `v2.0.0` if the API changes, otherwise `v1.3.0`.

## M6: Maintenance

**Set up once**

- [ ] Automated MongoDB backups, with a tested restore
- [ ] Monitoring and alerts for health, errors and ingestion delay
- [ ] Automated dependency update requests
- [ ] Changelog and release checklist
- [ ] Runbook for outages, key rotation and restores

**Repeat**

| How often | Task |
|---|---|
| Weekly | Review dependency updates and audit results |
| Monthly | Review noisy rules and false positives; update base images |
| Quarterly | Test a restore, rotate secrets and API keys, review analyst accounts |
| Every release | Run k6, update the docs, tag the version and update `docker-compose.yaml` |

**Exit criteria:** none. The project stays here, and new features start a new milestone.

---

## Keeping this file current

Update the checkboxes in the same merge request as the work, and **commit this file** so it isn't lost again.
