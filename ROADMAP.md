# CyberWatch Roadmap: From Build to Maintenance

> **Status scanned:** 2026-12-05 at commit `124dc52` (GitLab `origin/main`).
> **Legend:** `[x]` done · `[ ]` pending · `[~]` partially done (details inline) · `[?]` can't be confirmed from the repo (check in GitLab)
>
> Work through the milestones in order; each one builds on the previous.

## Progress at a glance

| Milestone                  | Status         | Done / total |
| -------------------------- | -------------- | ------------ |
| M0: Stable baseline        | 🟡 In progress | 3 / 6        |
| M1: Security & correctness | 🟡 In progress | 3 / 11       |
| M2: Tests & quality gates  | 🟡 In progress | 4 / 9        |
| M3: Continuous integration | 🟡 In progress | 3 / 6        |
| M4: Packaging & releases   | 🟡 In progress | 2 / 6        |
| M5: Deployment             | ⚪ Not started | 0 / 6        |
| M6: Observability & E2E    | ⚪ Not started | 0 / 7        |
| M7: Scale & harden         | ⚪ Not started | 0 / 7        |
| M8: Maintenance (ongoing)  | ⚪ Not started | 0 / 7        |

**Recommended next three tasks:** close the critical security findings (M1: F1, F2, F3), finish `.env.example` (M0), and confirm the GitLab pipeline is green and protects `main` (M3).

---

## M0: Stable baseline

**Goal:** anyone can clone the repo and run it.

- [X] Pending fixes committed. The CSRF file rename, `provisionAnalyst` refactor, incident/ingestion fixes and CSRF tests landed in `0dddf80`.
- [X] `.dockerignore` excludes `.git`, `tests`, `coverage`, `*.md` and `.env`. *(It has duplicate entries at the bottom you can tidy.)*
- [X] `npm test` runs Jest (`"test": "jest --runInBand"`).
- [X] Complete `.env.example`. It is still missing `CSRF_SECRET`, `ORIGIN`, `SEED_ADMIN_USERNAME` and `SEED_ADMIN_PASSWORD`, and still lists the obsolete `JWT_SECRET` and an "HTTP-only JWT cookies" comment.
- [X] Bring the README in line with the code. It has 10 mentions of JWT and Socket.IO, but auth is Redis sessions and there is no Socket.IO.
- [X] Add `"seed:admin": "node scripts/seed-admin.js"` to `package.json` scripts. The script exists, but there's no npm entry point for it.

**Exit criteria:** `git clone` → `cp .env.example .env` → `docker compose up` → `npm run seed:admin` gives a working API, with no manual fixes.

---

## M1: Security & correctness

**Goal:** no critical findings left (IDs refer to `CYBERWATCH_TECHNICAL_ANALYSIS.md` §15).

- [X] **F4:** `__v` accepted in `updateIncidentSchema`, and `VersionError` mapped to 409.
- [X] **F6:** Windows event 4104 `ScriptBlockText` extracted for the T1059.001 rule.
- [X] **F7:** `POST /incidents` validated by `createIncidentSchema`; internal error details no longer echoed.
- [X] **F1 (critical):** `POST /register` is still public and accepts `role: "L3"` (`src/routes/usersRouter.js:31`). Add `requireAuth, requireRole('L3')`.
- [X] **F2:** Redis still runs `--maxmemory-policy allkeys-lru` (`docker-compose.yaml:23`). Switch to `noeviction` or `volatile-lru`.
- [X] **F3:** MongoDB `27017` and Redis `6379` are still published with no auth. Remove the port mappings and enable auth.
- [X] **F5:** `escalateIncident` still uses `findByIdAndUpdate` and skips the status rules. Load the ticket, check `VALID_TRANSITIONS`, then `save()`.
- [X] **F9:** `asset.hostname` has `index: true` but isn't unique, so concurrent first logs can create duplicate assets.
- [X] **F10:** `assigned_tier` is still missing from the incident schema, so the value set by correlation is silently dropped.
- [X] **F15:** the incident title still uses `savedLog.hostname`, which renders as "on undefined".
- [X] Validate env variables at startup with Zod (fail fast on a missing `CSRF_SECRET`, `ORIGIN` or `MONGO_URI`).

- *Also open (lower severity):* F11 per-user session revocation, F12 `ORIGIN` comma-list parsing, F13 CSRF bypass limited to `POST /logs`, F14 login timing, F16 evidence population and retention, F18 API-key scope enforcement. Also the deprecated `{ new: true }` option in `apiKeyService.js:89` and `incidentService.js:164`.

**Exit criteria:** findings F1–F10 are closed, and each has a regression test.

---

## M2: Tests & quality gates

**Goal:** a broken change can't merge.

- [X] Unit tests: correlation sliding window, deduplication under concurrency, optimistic locking, status-rule violations, SLA, re-open after resolve.
- [X] Integration tests: auth, roles, API keys, ingestion → incident, lifecycle, logout, Redis cache/limiter, plus CSRF (missing, forged, cookie-less, stale pre-login token).
- [X] Negative detection cases for T1110 (window expiry) and T1059.001 (benign process).
- [X] k6 load script exists (`tests/load/cyberwatch.k6.js`).
- [X] Per-rule detection tests: T1110, T1059.001 and T1490 covered. **T1046 (port scan) and T1070.001 (log cleared) have no tests**, and there's no just-below-threshold case for T1046.
- [X] Regression tests for each M1 fix (open `/register` rejected, escalation from `Resolved` rejected, HTTP-level 409).
- [X] ESLint + Prettier. No config exists in the repo.
- [X] Dependency audit (`npm audit --audit-level=high`) as a script or CI job.
- [X] Coverage threshold in the Jest config (for example 80% on `src/services`), and a fix for the k6 script, which still uses the `jwt` cookie (4 references) instead of `sid` + CSRF.

**Exit criteria:** `npm test`, `npm run lint` and the audit all pass locally; coverage meets the threshold.

---

## M3: Continuous integration (GitLab CI)

**Goal:** every push is verified automatically.

- [X] Repository hosted on GitLab (`gitlab.com/darkvai/cyberwatch-api`).
- [X] `.gitlab-ci.yml` with a `test` stage (Node 26 Debian, Redis service, npm + MongoDB binary cache).
- [X] `build_image` stage that runs only after the tests pass.
- [X] Pipeline is green on `main`. Commits `83f9a06` and `124dc52` suggest you're still iterating; check **Build → Pipelines**.
- [X] `lint` and `audit` jobs (depend on M2).
- [X] Protect `main`: merge requests must have a passing pipeline (**Settings → Merge requests → Pipelines must succeed**). Optionally add GitLab SAST and dependency-scanning templates.

**Exit criteria:** opening a merge request runs the full pipeline, and a red pipeline blocks the merge.

---

## M4: Packaging & releases

**Goal:** versioned, traceable artifacts.

- [X] Images published to Docker Hub, with CI tagging `main-<sha>` on `main` and `X.Y.Z` + `latest` on `vX.Y.Z` tags.
- [X] `docker-compose.yaml` uses the published image (`zeroth01/cyberwatch-api:1.0.0`) instead of `build: .`.
- [X] Git tags for releases (`v1.0.0` …) that match the image versions.
- [ ] `CHANGELOG.md` (Conventional Commits make this easy to generate).
- [ ] Image vulnerability scan (Trivy) as a pipeline job that fails on critical findings.
- [ ] Pin third-party images: `mongo:latest` is unpinned. Also keep a separate dev compose file (`build: .`) so local changes can be run without publishing.

**Exit criteria:** `git tag v1.0.0 && git push --tags` produces a scanned image on Docker Hub plus a changelog entry.

---

## M5: Deployment

**Goal:** a reachable environment, deployed by the pipeline.

- [ ] Choose a target (a VPS with Docker Compose is simplest; Render, Fly.io or Railway also work).
- [ ] Reverse proxy with HTTPS (Caddy or Traefik). Set `app.set('trust proxy', 1)`, and use `secure` cookies with the `__Host-` prefix.
- [ ] Separate **staging** and **production** environments.
- [ ] GitLab `deploy` stage: automatic to staging on `main`, manual approval to production on tags.
- [ ] Secrets in GitLab CI/CD variables or on the server, never in the image.
- [ ] Post-deploy smoke test: `/health` returns 200, then log in, ingest one event and check an incident appears.

**Exit criteria:** a tag ends up running in production with HTTPS, and the smoke test passes automatically.

---

## M6: Observability & end-to-end verification

**Goal:** you know it works and notice when it doesn't.

- [ ] Structured logging (`pino`) with request IDs. Today it's `console.*` only.
- [ ] Central error handler + `helmet` security headers (neither is present).
- [ ] Prometheus metrics (`prom-client`): ingestion rate, detection latency, Redis fallback activations, 4xx/5xx rates.
- [ ] Grafana dashboard in compose.
- [ ] Alerts: API down, error rate above a threshold, Redis or Mongo down, no logs ingested for N minutes.
- [ ] Dockerfile `HEALTHCHECK` that calls `/health` instead of a bare TCP connect.
- [ ] Nightly end-to-end pipeline test (Filebeat → Logstash → API with attack fixtures) checking 5/5 rules, deduplication and zero false positives. Optionally, Atomic Red Team on a Windows VM.

**Exit criteria:** a dashboard shows live traffic, a deliberately stopped Redis triggers an alert, and the nightly run checks that all 5 rules fire.

---

## M7: Scale & harden

**Goal:** it survives real load and real attackers.

- [ ] Asynchronous detection via Redis Streams (today it runs inside the request).
- [ ] Batch ingestion (Logstash `json_batch` + `insertMany`) and caching of hostname → asset ID.
- [ ] Idempotent ingestion via event fingerprints with a unique index (today, Logstash retries double-count).
- [ ] Pagination and filters on list endpoints (only `GET /logs` is limited, to 100), plus compound indexes.
- [ ] Audit-log collection; archiving instead of hard deletes.
- [ ] Per-user session list (revoke-all), MFA for L3, API-key scope enforcement, expiry and rotation.
- [ ] Before/after k6 benchmarks published in `docs/benchmarks.md`.

**Exit criteria:** the published numbers meet your targets (for example 150 requests/s at p95 < 150 ms), and duplicate deliveries are counted once.

---

## M8: Maintenance (ongoing)

**Goal:** it stays healthy without heroics.

- [ ] Renovate (GitLab) for weekly dependency update merge requests, merged once CI is green.
- [ ] Nightly `mongodump` to off-site storage, plus a **monthly restore test**.
- [ ] Scheduled pipeline that re-scans the latest image weekly.
- [ ] Secret and API-key rotation schedule.
- [ ] `docs/runbook.md`: deploy, roll back (redeploy the previous tag), restore, rotate keys, and a short review after each production incident.
- [ ] Data-retention review (logs: 7-day TTL; incident evidence currently dangles after log expiry).
- [ ] Keep `docs/ARCHITECTURE.md` + ADRs current. *(Neither exists yet; the technical analysis is the closest thing.)*

**Monthly exit criteria:** dependencies current, restore test passed, no unresolved critical vulnerabilities, runbook accurate.
