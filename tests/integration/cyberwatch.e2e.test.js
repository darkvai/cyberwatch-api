process.env.ORIGIN = process.env.ORIGIN || 'http://localhost:3000';

// Must be required before app so CSRF_SECRET is set.
const { BASE, CSRF_HEADER, fetchCsrfToken, csrfRequest } = require('../helpers/csrf');

const request = require('supertest');
const mongoose = require('mongoose');
const { closeRedis } = require('../../src/config/redis');
const { MongoMemoryServer } = require('mongodb-memory-server');

const app = require('../../app');
const Analyst = require('../../src/models/analyst');
const ApiKey = require('../../src/models/ApiKey');
const Incident = require('../../src/models/incident');
const Asset = require('../../src/models/asset');
const { provisionAnalyst } = require('../../src/services/analystService');
const assetService = require('../../src/services/assetService');

const os = require('os');

let mongoServer;

beforeAll(async () => {
    mongoServer = await MongoMemoryServer.create();
    await mongoose.connect(mongoServer.getUri(), { serverSelectionTimeoutMS: 5000, runtimeAdapters: { os } });
    await Incident.syncIndexes();
    await ApiKey.syncIndexes();
    await Analyst.syncIndexes(); // unique username index -> 409 on duplicates

    // /register is L3-only, so the first L3 is bootstrapped through the service layer,
    // exactly like scripts/seed-admin.js does in production.
    await provisionAnalyst({
        name: 'Lead Analyst',
        username: 'e2e_l3',
        password: 'Password123!',
        role: 'L3',
    });
}, 60_000);

afterAll(async () => {
    await mongoose.disconnect();
    await closeRedis();
    if (mongoServer) {
        await mongoServer.stop();
    }
});

describe('CyberWatch API — End-to-End (Supertest)', () => {
    let anonAgent; // unauthenticated browser-like client (keeps CSRF cookie)
    let l3Agent;
    let l1Agent;
    let apiKey;
    let createdIncidentId;

    beforeAll(() => {
        anonAgent = request.agent(app);
        l3Agent = request.agent(app);
        l1Agent = request.agent(app);
    });

    // ── 0. CSRF Protection ────────────────────────────────────────────────
    describe('CSRF Protection', () => {
        test('GET /csrf-token returns a token and sets the CSRF cookie', async () => {
            const res = await anonAgent.get(`${BASE}/csrf-token`);
            expect(res.status).toBe(200);
            expect(typeof res.body.csrfToken).toBe('string');
            expect(res.body.csrfToken.length).toBeGreaterThan(0);

            const cookies = res.headers['set-cookie'] || [];
            const csrfCookie = cookies.find((c) => c.startsWith('cw.x-csrf-token='));
            expect(csrfCookie).toBeDefined();
            expect(csrfCookie).toMatch(/SameSite=Strict/i);
        });

        test('rejects a state-changing request with no CSRF token (403)', async () => {
            const res = await anonAgent
                .post(`${BASE}/register`)
                .send({ name: 'No Token', username: 'csrf_none', password: 'Password123!' });
            expect(res.status).toBe(403);
            expect(res.body.error).toBe('Invalid or missing CSRF token');
        });

        test('rejects a forged CSRF header that does not match the cookie (403)', async () => {
            await fetchCsrfToken(anonAgent);
            const res = await anonAgent
                .post(`${BASE}/register`)
                .set(CSRF_HEADER, 'forged.token')
                .send({ name: 'Forged', username: 'csrf_forged', password: 'Password123!' });
            expect(res.status).toBe(403);
        });

        test('rejects a valid token presented without its cookie (403)', async () => {
            const token = await fetchCsrfToken(anonAgent);
            // Fresh client without the CSRF cookie, i.e. a cross-site attacker who stole only the header value
            const res = await request(app)
                .post(`${BASE}/register`)
                .set(CSRF_HEADER, token)
                .send({ name: 'No Cookie', username: 'csrf_nocookie', password: 'Password123!' });
            expect(res.status).toBe(403);
        });

        test('GET requests are not CSRF-checked', async () => {
            const res = await request(app).get(`${BASE}/me`);
            expect(res.status).toBe(401); // reaches auth, not blocked by CSRF
        });
    });

    test('a cw_live_ Bearer header does not skip CSRF outside POST /logs', async () => {
        const res = await request(app)
            .post(`${BASE}/incidents/665a1b2c3d4e5f6a7b8c9d0e`)
            .set('Authorization', 'Bearer cw_live_some_key')
            .send({ status: 'Resolved' });

        expect(res.status).toBe(403);
        expect(res.body.error).toBe('Invalid or missing CSRF token');
    });
    test('a cw_live_ Bearer header does not skip CSRF delete /incidents/:id', async () => {
        const res = await request(app)
            .delete(`${BASE}/incidents/:${createdIncidentId}`)
            .set('Authorization', 'Bearer cw_live_some_key');

        expect(res.status).toBe(403);
        expect(res.body.error).toBe('Invalid or missing CSRF token');
    });

    // ── 1. Authentication & RBAC ──────────────────────────────────────────
    describe('Authentication & RBAC', () => {
        test('POST /register rejects anonymous callers (401) — F1 regression', async () => {
            const res = await csrfRequest(anonAgent, 'post', `${BASE}/register`, {
                name: 'Intruder',
                username: 'intruder',
                password: 'Password123!',
                role: 'L3',
            });
            expect(res.status).toBe(401);
            expect(await Analyst.exists({ username: 'intruder' })).toBeNull();
        });

        test('POST /login sets an HTTP-only sid session cookie for the seeded L3', async () => {
            const loginL3 = await csrfRequest(l3Agent, 'post', `${BASE}/login`, {
                username: 'e2e_l3',
                password: 'Password123!',
            });
            expect(loginL3.status).toBe(200);
            const l3Sid = (loginL3.headers['set-cookie'] || []).find((c) => c.startsWith('sid='));
            expect(l3Sid).toBeDefined();
            expect(l3Sid).toMatch(/HttpOnly/i);
        });

        test('POST /register lets an L3 provision an L1, who can then log in', async () => {
            const created = await csrfRequest(l3Agent, 'post', `${BASE}/register`, {
                name: 'Tier 1 Analyst',
                username: 'e2e_l1',
                password: 'Password123!',
                role: 'L1',
            });
            expect(created.status).toBe(201);
            expect(created.body.analyst.username).toBe('e2e_l1');

            const loginL1 = await csrfRequest(l1Agent, 'post', `${BASE}/login`, {
                username: 'e2e_l1',
                password: 'Password123!',
            });
            expect(loginL1.status).toBe(200);
            expect((loginL1.headers['set-cookie'] || []).some((c) => c.startsWith('sid='))).toBe(true);
        });

        test('POST /register rejects L1 callers (403) — F1 regression', async () => {
            const res = await csrfRequest(l1Agent, 'post', `${BASE}/register`, {
                name: 'Self Promotion',
                username: 'l1_made_l3',
                password: 'Password123!',
                role: 'L3',
            });
            expect(res.status).toBe(403);
            expect(res.body.error).toMatch(/Access Denied/);
            expect(await Analyst.exists({ username: 'l1_made_l3' })).toBeNull();
        });

        test('POST /register rejects duplicate username with 409', async () => {
            const res = await csrfRequest(l3Agent, 'post', `${BASE}/register`, {
                name: 'Duplicate',
                username: 'e2e_l3',
                password: 'Password123!',
                role: 'L1',
            });
            expect(res.status).toBe(409);
        });

        test('a CSRF token issued before login is rejected after login (session-bound)', async () => {
            const agent = request.agent(app);
            const preLoginToken = await fetchCsrfToken(agent);

            const login = await agent
                .post(`${BASE}/login`)
                .set(CSRF_HEADER, preLoginToken)
                .send({ username: 'e2e_l3', password: 'Password123!' });
            expect(login.status).toBe(200);

            // Identifier switched from IP to sid -> stale token must fail
            const stale = await agent
                .post(`${BASE}/admin/api-keys`)
                .set(CSRF_HEADER, preLoginToken)
                .send({ consumer_name: 'Stale Token Consumer' });
            expect(stale.status).toBe(403);

            // Re-fetching after login works and is the required client flow
            const fresh = await csrfRequest(agent, 'post', `${BASE}/logout`);
            expect(fresh.status).toBe(200);
        });

        test('GET /me returns authenticated user and rejects unauthenticated requests', async () => {
            const unauth = await request(app).get(`${BASE}/me`);
            expect(unauth.status).toBe(401);

            const auth = await l3Agent.get(`${BASE}/me`);
            expect(auth.status).toBe(200);
            expect(auth.body.logged_in).toBe(true);
            expect(auth.body.user.role).toBe('L3');
        });

        test('POST /admin/api-keys enforces L3 RBAC and issues key to L3', async () => {
            const forbidden = await csrfRequest(l1Agent, 'post', `${BASE}/admin/api-keys`, {
                consumer_name: 'Unauthorized Consumer',
            });
            expect(forbidden.status).toBe(403);
            expect(forbidden.body.error).toMatch(/Access Denied/);

            const created = await csrfRequest(l3Agent, 'post', `${BASE}/admin/api-keys`, {
                consumer_name: 'E2E Winlogbeat',
            });
            expect(created.status).toBe(201);
            expect(created.body.key).toMatch(/^cw_live_/);
            apiKey = created.body.key;
        });

        test('GET /admin/api-keys lists key metadata without exposing hashes', async () => {
            const res = await l3Agent.get(`${BASE}/admin/api-keys`);
            expect(res.status).toBe(200);
            expect(Array.isArray(res.body)).toBe(true);
            expect(res.body.length).toBeGreaterThanOrEqual(1);
            expect(res.body[0].consumer_name).toBe('E2E Winlogbeat');
            expect(res.body[0].key_hash).toBeUndefined();
        });
    });

    // ── 2. Log Ingestion, Asset Discovery & Correlation ───────────────────
    // M2M ingestion uses `Bearer cw_live_...` and is exempt from CSRF, so plain request(app) is used.
    describe('Log Ingestion -> Asset Discovery -> Correlation Engine', () => {
        test('POST /logs rejects missing/invalid API keys and malformed payloads', async () => {
            // No Authorization header: the global CSRF check runs before requireApiKey -> 403
            const noAuth = await request(app).post(`${BASE}/logs`).send({ hostname: 'PC-1' });
            expect(noAuth.status).toBe(403);

            // cw_live_ prefix skips CSRF, then requireApiKey rejects the unknown key -> 401
            const badKey = await request(app)
                .post(`${BASE}/logs`)
                .set('Authorization', 'Bearer cw_live_not_a_real_key')
                .send({ hostname: 'PC-1' });
            expect(badKey.status).toBe(401);

            const badPayload = await request(app)
                .post(`${BASE}/logs`)
                .set('Authorization', `Bearer ${apiKey}`)
                .send({ invalid: 'data' });
            expect(badPayload.status).toBe(400);
        });
        test('concurrent first sightings of a host create exactly one asset (F9)', async () => {
            await Asset.syncIndexes();
            await Promise.all(
                Array.from({ length: 10 }, () =>
                    assetService.discoverAndRegisterAsset('WIN-RACE-01', '10.0.0.9')
                )
            );
            expect(await Asset.countDocuments({ hostname: 'win-race-01' })).toBe(1);
        });

        test('POST /logs with Winlogbeat 4688 (-enc) ingests log, registers asset, and triggers T1059.001 incident', async () => {
            const res = await request(app)
                .post(`${BASE}/logs`)
                .set('Authorization', `Bearer ${apiKey}`)
                .send({
                    host: { hostname: 'E2E-HR-PC', ip: ['10.10.1.25'] },
                    event: { code: '4688', severity: 'high' },
                    process: { command_line: 'powershell.exe -enc SQBFAFgA' },
                    message: 'Suspicious PowerShell execution',
                });

            expect(res.status).toBe(201);
            expect(res.body.logId).toBeDefined();

            // Verify Asset Discovery
            const assetsRes = await l1Agent.get(`${BASE}/assets`);
            expect(assetsRes.status).toBe(200);
            expect(assetsRes.body.some((a) => a.hostname === 'e2e-hr-pc')).toBe(true);

            // Verify Log Storage
            const logsRes = await l1Agent.get(`${BASE}/logs`);
            expect(logsRes.status).toBe(200);
            expect(logsRes.body.some((l) => l.event_type === 'Process_Creation')).toBe(true);

            // Verify Incident Created by Correlation Engine
            const incRes = await l1Agent.get(`${BASE}/incidents`);
            expect(incRes.status).toBe(200);
            const psIncident = incRes.body.find((i) => i.rule_id === 'RULE_T1059_001_POWERSHELL');
            expect(psIncident).toBeDefined();
            expect(psIncident.status).toBe('Open');
            expect(psIncident.due_at).toBeDefined();
            createdIncidentId = psIncident._id; // set before further asserts so later lifecycle tests still run
            // F15: title names the discovered asset (normalized hostname), never "undefined"
            expect(psIncident.title).toBe(
                '[T1059.001] Obfuscated or Suspicious PowerShell Execution on e2e-hr-pc'
            );
        });

        test('POST /logs with 5x Winlogbeat 4625 triggers T1110 Brute Force incident', async () => {
            for (let i = 0; i < 5; i++) {
                const res = await request(app)
                    .post(`${BASE}/logs`)
                    .set('Authorization', `Bearer ${apiKey}`)
                    .send({
                        host: { hostname: 'E2E-DC-01', ip: ['10.10.0.5'] },
                        event: { code: '4625', severity: 'high' },
                        message: `Failed logon attempt #${i + 1}`,
                    });
                expect(res.status).toBe(201);
            }

            const incRes = await l3Agent.get(`${BASE}/incidents`);
            expect(incRes.status).toBe(200);
            const bfIncident = incRes.body.find((i) => i.rule_id === 'RULE_T1110_BRUTE_FORCE');
            expect(bfIncident).toBeDefined();
            expect(bfIncident.related_logs).toHaveLength(5);
            // F15 on the threshold (sliding-window) path
            expect(bfIncident.title).toBe('[T1110] Brute Force Authentication Attempt on e2e-dc-01');
        });

        test('POST /logs accepts CEF firewall deny logs', async () => {
            const res = await request(app)
                .post(`${BASE}/logs`)
                .set('Authorization', `Bearer ${apiKey}`)
                .send({
                    raw: 'CEF:0|Fortinet|FortiGate|7.0|Deny|Port scan|7|src=10.10.9.9 shost=E2E-FW-01',
                });
            expect(res.status).toBe(201);

            const logsRes = await l1Agent.get(`${BASE}/logs`);
            expect(logsRes.body.some((l) => l.event_type === 'Firewall_Deny')).toBe(true);
        });
    });

    // ── 3. Incident Lifecycle & RBAC ──────────────────────────────────────
    describe('Incident Lifecycle & RBAC', () => {
        test('PATCH /incidents/:id without a CSRF token is rejected even for an authenticated L3', async () => {
            const res = await l3Agent
                .patch(`${BASE}/incidents/${createdIncidentId}`)
                .send({ status: 'In Progress' });
            expect(res.status).toBe(403);
            expect(res.body.error).toBe('Invalid or missing CSRF token');
        });

        test('PATCH /incidents/:id rejects L1 (403) and allows L3 status transitions', async () => {
            const forbidden = await csrfRequest(l1Agent, 'patch', `${BASE}/incidents/${createdIncidentId}`, {
                status: 'In Progress',
            });
            expect(forbidden.status).toBe(403);
            expect(forbidden.body.error).toMatch(/Access Denied/);

            const inProgress = await csrfRequest(l3Agent, 'patch', `${BASE}/incidents/${createdIncidentId}`, {
                status: 'In Progress',
            });
            expect(inProgress.status).toBe(200);
            expect(inProgress.body.status).toBe('In Progress');

            const resolved = await csrfRequest(l3Agent, 'patch', `${BASE}/incidents/${createdIncidentId}`, {
                status: 'Resolved',
            });
            expect(resolved.status).toBe(200);
            expect(resolved.body.status).toBe('Resolved');
        });

        test('PUT /incidents/:id/escalate rejects L1 (403) and lets L3 escalate an Open incident', async () => {
            const incRes = await l3Agent.get(`${BASE}/incidents`);
            const bfIncident = incRes.body.find(
                (i) => i.rule_id === 'RULE_T1110_BRUTE_FORCE' && i.status === 'Open'
            );
            expect(bfIncident).toBeDefined();

            const forbidden = await csrfRequest(
                l1Agent,
                'put',
                `${BASE}/incidents/${bfIncident._id}/escalate`,
                {
                    escalation_reason: 'L1 should not be able to escalate',
                }
            );
            expect(forbidden.status).toBe(403);

            const escalated = await csrfRequest(
                l3Agent,
                'put',
                `${BASE}/incidents/${bfIncident._id}/escalate`,
                {
                    escalation_reason: 'Brute force against the DC, needs L3',
                }
            );
            expect(escalated.status).toBe(200);
            expect(escalated.body.incident.status).toBe('Escalated');
            expect(escalated.body.incident.escalation_reason).toBe('Brute force against the DC, needs L3');

            // Escalated → Escalated is not an allowed transition
            const again = await csrfRequest(l3Agent, 'put', `${BASE}/incidents/${bfIncident._id}/escalate`, {
                escalation_reason: 'Escalating twice',
            });
            expect(again.status).toBe(400);
        });

        test('PUT /incidents/:id/escalate cannot reopen a Resolved incident (400) — F5 regression', async () => {
            const res = await csrfRequest(l3Agent, 'put', `${BASE}/incidents/${createdIncidentId}/escalate`, {
                escalation_reason: 'Trying to bypass the terminal Resolved state',
            });
            expect(res.status).toBe(400);
            expect(res.body.error).toMatch(/Invalid status transition/);

            const after = await l3Agent.get(`${BASE}/incidents/${createdIncidentId}`);
            expect(after.body.status).toBe('Resolved');
        });

        test('PUT /incidents/:id/escalate returns 404 for an unknown incident', async () => {
            const res = await csrfRequest(l3Agent, 'put', `${BASE}/incidents/${'0'.repeat(24)}/escalate`, {
                escalation_reason: 'Ghost ticket',
            });
            expect(res.status).toBe(404);
        });
        // Fresh manual incident per test, so these don't depend on earlier tests' state
        const createFixtureIncident = async (title) => {
            const res = await csrfRequest(l3Agent, 'post', `${BASE}/incidents`, {
                title,
                description: 'M1 regression fixture',
                severity: 'Low',
            });
            expect(res.status).toBe(201);
            return res.body.incident;
        };

        test('PATCH with a stale __v returns 409 and leaves the incident unchanged', async () => {
            const inc = await createFixtureIncident('Stale version fixture');
            const url = `${BASE}/incidents/${inc._id}`;

            const first = await csrfRequest(l3Agent, 'patch', url, { status: 'In Progress', __v: inc.__v });
            expect(first.status).toBe(200);
            expect(first.body.__v).toBe(inc.__v + 1);

            // Same (now outdated) version: a second analyst working from a stale view
            const stale = await csrfRequest(l3Agent, 'patch', url, { status: 'Escalated', __v: inc.__v });
            expect(stale.status).toBe(409);
            expect(stale.body.error).toMatch(/conflict/i);

            const after = await l3Agent.get(url);
            expect(after.body.status).toBe('In Progress');
        });

        test('two concurrent PATCHes with the same __v: exactly one wins, the other gets 409', async () => {
            const inc = await createFixtureIncident('Concurrent update fixture');
            const url = `${BASE}/incidents/${inc._id}`;

            // One token for both requests: fetching two at once on the same agent would overwrite the CSRF cookie
            const token = await fetchCsrfToken(l3Agent);
            const send = (status) =>
                l3Agent.patch(url).set(CSRF_HEADER, token).send({ status, __v: inc.__v });

            // In Progress <-> Escalated is valid in both orders, so the loser can only fail on the version
            const results = await Promise.all([send('In Progress'), send('Escalated')]);
            const statuses = results.map((r) => r.status).sort();

            expect(statuses).toEqual([200, 409]);
            expect(results.find((r) => r.status === 409).body.error).toMatch(/conflict/i);
        });

        test('PATCH cannot move a Resolved incident to another status (400)', async () => {
            const inc = await createFixtureIncident('Resolved terminal fixture');
            const url = `${BASE}/incidents/${inc._id}`;

            const resolved = await csrfRequest(l3Agent, 'patch', url, { status: 'Resolved' });
            expect(resolved.status).toBe(200);

            for (const status of ['Open', 'In Progress', 'Escalated']) {
                const res = await csrfRequest(l3Agent, 'patch', url, { status });
                expect(res.status).toBe(400);
                expect(res.body.error).toMatch(/Invalid status transition/);
            }

            const after = await l3Agent.get(url);
            expect(after.body.status).toBe('Resolved');
        });
        test('DELETE /incidents/:id rejects L1 (403) and allows L3', async () => {
            const forbidden = await csrfRequest(l1Agent, 'delete', `${BASE}/incidents/${createdIncidentId}`);
            expect(forbidden.status).toBe(403);
            expect(forbidden.body.error).toMatch(/Access Denied/);

            const deleted = await csrfRequest(l3Agent, 'delete', `${BASE}/incidents/${createdIncidentId}`);
            expect(deleted.status).toBe(200);
            expect(deleted.body.deletedId).toBe(createdIncidentId);
        });
    });

    // ── 4. Logout ─────────────────────────────────────────────────────────
    describe('Session Logout', () => {
        test('POST /logout clears sid cookie and invalidates session', async () => {
            const res = await csrfRequest(l1Agent, 'post', `${BASE}/logout`);
            expect(res.status).toBe(200);
            expect((res.headers['set-cookie'] || []).some((c) => /^sid=;/.test(c))).toBe(true);

            const after = await l1Agent.get(`${BASE}/me`);
            expect(after.status).toBe(401);
        });
    });
});
