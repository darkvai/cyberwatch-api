#!/usr/bin/env node
/**
 * CyberWatch API — Full Endpoint Verification Script
 *
 * Exercises every mounted HTTP endpoint in app.js and src/routes/*.js,
 * verifying happy paths, validation errors, authentication, RBAC (L1/L2/L3),
 * multi-format log ingestion, MITRE correlation, incident FSM lifecycle,
 * and session invalidation.
 *
 * Usage:
 *   node scripts/test-endpoints.js [options]
 *
 * Options:
 *   --base-url <url>       Target server URL (default: BASE_URL env or http://localhost:3000)
 *   --api-key <key>        Optional existing API key to use for log ingestion
 *   --timeout <ms>         Per-request timeout in ms (default: 10000)
 *   --skip-login-failure   Skip invalid-credentials /login test (saves 1 loginLimiter slot)
 *   --verbose, -v          Print HTTP status and timing for every check
 *   --help, -h             Show help
 *
 * Note:
 *   POST /v1/cyberwatch/login is rate-limited to 5 attempts per 15 minutes per IP
 *   in non-test environments. By default this script makes 4 /login calls (L3, L1, L2,
 *   plus 1 invalid-credentials check) or 3 calls with --skip-login-failure.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const API_PREFIX = '/v1/cyberwatch';

// ── CLI Configuration ────────────────────────────────────────────────────────

function loadDefaultPort() {
    if (process.env.PORT) return process.env.PORT;
    try {
        const envPath = path.resolve(__dirname, '..', '.env');
        if (fs.existsSync(envPath)) {
            const match = fs.readFileSync(envPath, 'utf8').match(/^\s*PORT\s*=\s*(\d+)/m);
            if (match) return match[1];
        }
    } catch (_) {
        // Ignore .env read issues and fall back to 3000
    }
    return '3000';
}

function parseArgs(argv) {
    const config = {
        baseUrl: (process.env.BASE_URL || `http://localhost:${loadDefaultPort()}`).replace(/\/+$/, ''),
        apiKey: process.env.API_KEY || '',
        timeoutMs: 10000,
        skipLoginFailure: false,
        verbose: false,
        help: false,
    };

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            config.help = true;
        } else if (arg === '--verbose' || arg === '-v') {
            config.verbose = true;
        } else if (arg === '--skip-login-failure') {
            config.skipLoginFailure = true;
        } else if (arg === '--base-url' && argv[i + 1]) {
            config.baseUrl = argv[++i].replace(/\/+$/, '');
        } else if (arg.startsWith('--base-url=')) {
            config.baseUrl = arg.slice('--base-url='.length).replace(/\/+$/, '');
        } else if (arg === '--api-key' && argv[i + 1]) {
            config.apiKey = argv[++i];
        } else if (arg.startsWith('--api-key=')) {
            config.apiKey = arg.slice('--api-key='.length);
        } else if (arg === '--timeout' && argv[i + 1]) {
            config.timeoutMs = Number.parseInt(argv[++i], 10) || config.timeoutMs;
        } else if (arg.startsWith('--timeout=')) {
            config.timeoutMs = Number.parseInt(arg.slice('--timeout='.length), 10) || config.timeoutMs;
        } else {
            throw new Error(`Unknown or incomplete argument: ${arg}`);
        }
    }

    return config;
}

function printHelp() {
    console.log(`
CyberWatch API — All-Endpoints Test Script

Usage:
  node scripts/test-endpoints.js [options]

Options:
  --base-url <url>       Target server base URL (default: http://localhost:<PORT|3000>)
                         Use http://localhost:5500 when running via docker-compose.yaml
  --api-key <key>        Pre-minted cw_live_... key (optional; L3 key creation is still tested)
  --timeout <ms>         Request timeout in milliseconds (default: 10000)
  --skip-login-failure   Skip invalid /login test to use 3 instead of 4 rate-limit slots
  --verbose, -v          Print details for passing tests too
  --help, -h             Show this help message

Endpoints Covered:
  Health & Docs : GET /health, GET /api-docs/, GET /api-docs.json
  Auth          : POST /register, POST /login, GET /me, POST /logout
  Admin         : POST /admin/api-keys, GET /admin/api-keys, DELETE /admin/api-keys(/:id)
  Logs & Assets : POST /logs (Winlogbeat, CEF, Native JSON), GET /logs, GET /assets
  Incidents     : GET /incidents, POST /incidents, GET /incidents/:id,
                  PATCH /incidents/:id, PUT /incidents/:id/escalate, DELETE /incidents/:id
`);
}

// ── ANSI Formatting ──────────────────────────────────────────────────────────

const useColor = Boolean(process.stdout.isTTY || process.env.FORCE_COLOR);
const C = {
    reset: useColor ? '\x1b[0m' : '',
    bold: useColor ? '\x1b[1m' : '',
    dim: useColor ? '\x1b[2m' : '',
    red: useColor ? '\x1b[31m' : '',
    green: useColor ? '\x1b[32m' : '',
    yellow: useColor ? '\x1b[33m' : '',
    cyan: useColor ? '\x1b[36m' : '',
};

// ── Cookie-Aware HTTP Client ─────────────────────────────────────────────────

class HttpClient {
    constructor(baseUrl, timeoutMs) {
        this.baseUrl = baseUrl;
        this.timeoutMs = timeoutMs;
        this.cookies = new Map();
    }

    getCookie(name) {
        return this.cookies.get(name);
    }

    cookieHeader() {
        return Array.from(this.cookies.entries())
            .map(([k, v]) => `${k}=${v}`)
            .join('; ');
    }

    applySetCookies(headers) {
        let rawList = [];
        if (typeof headers.getSetCookie === 'function') {
            rawList = headers.getSetCookie();
        } else {
            const single = headers.get('set-cookie');
            if (single) rawList = [single];
        }

        for (const entry of rawList) {
            const parts = entry.split(';').map((p) => p.trim());
            const eqIdx = parts[0].indexOf('=');
            if (eqIdx === -1) continue;

            const name = parts[0].slice(0, eqIdx);
            const value = parts[0].slice(eqIdx + 1);
            const attrs = parts.slice(1).map((a) => a.toLowerCase());
            const isExpired =
                value === '' ||
                attrs.some((a) => a === 'max-age=0' || a.startsWith('expires=thu, 01 jan 1970'));

            if (isExpired) {
                this.cookies.delete(name);
            } else {
                this.cookies.set(name, value);
            }
        }
        return rawList;
    }

    async request(method, reqPath, options = {}) {
        const url = `${this.baseUrl}${reqPath}`;
        const headers = { ...(options.headers || {}) };

        if (options.body !== undefined && !headers['Content-Type'] && !headers['content-type']) {
            headers['Content-Type'] = 'application/json';
        }

        const hasExplicitCookie = Object.keys(headers).some((k) => k.toLowerCase() === 'cookie');
        if (!hasExplicitCookie && this.cookies.size > 0) {
            headers.Cookie = this.cookieHeader();
        }

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);

        try {
            const res = await fetch(url, {
                method,
                headers,
                body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
                redirect: options.redirect || 'follow',
                signal: controller.signal,
            });

            const setCookies = this.applySetCookies(res.headers);
            const rawText = await res.text();
            const contentType = res.headers.get('content-type') || '';

            let data = null;
            if (rawText) {
                if (contentType.includes('application/json') || /^[\s]*[{[]/.test(rawText)) {
                    try {
                        data = JSON.parse(rawText);
                    } catch (_) {
                        data = null;
                    }
                }
            }

            return {
                status: res.status,
                headers: res.headers,
                setCookies,
                data,
                rawText,
            };
        } catch (err) {
            if (err.name === 'AbortError') {
                throw new Error(`${method} ${reqPath} timed out after ${this.timeoutMs}ms`, { cause: err });
            }
            const causeCode = err.cause && err.cause.code ? ` (${err.cause.code})` : '';
            throw new Error(`${method} ${reqPath} failed: ${err.message}${causeCode}`, { cause: err });
        } finally {
            clearTimeout(timer);
        }
    }
}

// ── Assertions ───────────────────────────────────────────────────────────────

class AssertionError extends Error {
    constructor(message) {
        super(message);
        this.name = 'AssertionError';
    }
}

function previewBody(res) {
    if (res.data !== null) {
        const str = JSON.stringify(res.data);
        return str.length > 220 ? `${str.slice(0, 220)}...` : str;
    }
    const clean = (res.rawText || '').replace(/\s+/g, ' ').trim();
    return clean.length > 220 ? `${clean.slice(0, 220)}...` : clean || '<empty>';
}

function assert(condition, message) {
    if (!condition) {
        throw new AssertionError(message);
    }
}

function assertStatus(res, expected, label) {
    const allowed = Array.isArray(expected) ? expected : [expected];
    if (!allowed.includes(res.status)) {
        const rateLimitHint =
            res.status === 429
                ? ' [Rate limited by loginLimiter (5 req / 15 min per IP); wait or flush cw:rl:login:* in Redis]'
                : '';
        throw new AssertionError(
            `${label}: expected HTTP ${allowed.join(' or ')}, got ${res.status} — body: ${previewBody(res)}${rateLimitHint}`
        );
    }
}

function assertJson(res, label) {
    if (res.data === null || typeof res.data !== 'object') {
        throw new AssertionError(
            `${label}: expected JSON response, got HTTP ${res.status} — body: ${previewBody(res)}`
        );
    }
}

// ── Test Runner ──────────────────────────────────────────────────────────────

class TestRunner {
    constructor(verbose) {
        this.verbose = verbose;
        this.results = [];
    }

    section(title) {
        console.log(`\n${C.cyan}${C.bold}=== ${title} ===${C.reset}`);
    }

    async test(name, fn) {
        const started = Date.now();
        try {
            const note = await fn();
            const ms = Date.now() - started;
            this.results.push({ name, status: 'PASS', ms, note: note || '' });
            const suffix = this.verbose && note ? ` ${C.dim}(${note})${C.reset}` : '';
            console.log(`  ${C.green}[PASS]${C.reset} ${name} ${C.dim}[${ms}ms]${C.reset}${suffix}`);
            return true;
        } catch (err) {
            const ms = Date.now() - started;
            this.results.push({ name, status: 'FAIL', ms, error: err.message });
            console.log(`  ${C.red}[FAIL]${C.reset} ${name} ${C.dim}[${ms}ms]${C.reset}`);
            console.log(`         ${C.red}${err.message}${C.reset}`);
            return false;
        }
    }

    skip(name, reason) {
        this.results.push({ name, status: 'SKIP', ms: 0, error: reason });
        console.log(`  ${C.yellow}[SKIP]${C.reset} ${name} ${C.dim}— ${reason}${C.reset}`);
    }

    printSummary(totalMs) {
        const passed = this.results.filter((r) => r.status === 'PASS').length;
        const failed = this.results.filter((r) => r.status === 'FAIL').length;
        const skipped = this.results.filter((r) => r.status === 'SKIP').length;

        console.log(`\n${C.bold}==================== Summary ====================${C.reset}`);
        console.log(
            `Total: ${this.results.length} | ` +
                `${C.green}Passed: ${passed}${C.reset} | ` +
                `${failed ? C.red : C.green}Failed: ${failed}${C.reset} | ` +
                `${skipped ? C.yellow : C.dim}Skipped: ${skipped}${C.reset} | ` +
                `Duration: ${totalMs}ms`
        );

        if (failed > 0) {
            console.log(`\n${C.red}${C.bold}Failed Checks:${C.reset}`);
            for (const r of this.results.filter((x) => x.status === 'FAIL')) {
                console.log(`  - ${r.name}: ${r.error}`);
            }
        }
        console.log(`${C.bold}=================================================${C.reset}`);

        return failed === 0;
    }
}

// ── Main Test Suite ──────────────────────────────────────────────────────────

async function main() {
    let config;
    try {
        config = parseArgs(process.argv.slice(2));
    } catch (err) {
        console.error(`${C.red}${err.message}${C.reset}`);
        printHelp();
        process.exit(1);
    }

    if (config.help) {
        printHelp();
        process.exit(0);
    }

    const suiteStart = Date.now();
    const runId = Date.now().toString(36);
    const runner = new TestRunner(config.verbose);

    const unauth = new HttpClient(config.baseUrl, config.timeoutMs);
    const l3 = new HttpClient(config.baseUrl, config.timeoutMs);
    const l2 = new HttpClient(config.baseUrl, config.timeoutMs);
    const l1 = new HttpClient(config.baseUrl, config.timeoutMs);

    const password = 'TestPass123!';
    const users = {
        L3: `ep_l3_${runId}`,
        L2: `ep_l2_${runId}`,
        L1: `ep_l1_${runId}`,
    };

    const state = {
        l3LoggedIn: false,
        l2LoggedIn: false,
        l1LoggedIn: false,
        apiKey: config.apiKey,
        mintedRawKey: '',
        mintedKeyId: null,
        consumerName: `EndpointTest-${runId}`,
        hosts: {
            win: `EP-WIN-${runId}`,
            cef: `EP-CEF-${runId}`,
            native: `EP-JSON-${runId}`,
            ps: `EP-PS-${runId}`,
            audit: `EP-AUDIT-${runId}`,
            brute: `EP-BF-${runId}`,
        },
        incidentsToCleanup: [],
        psIncidentId: null,
        auditIncidentId: null,
        firstAssetId: null,
    };

    console.log(`${C.bold}CyberWatch Endpoint Test Suite${C.reset}`);
    console.log(`Target: ${config.baseUrl} | Run ID: ${runId}`);

    // Pre-flight reachability check
    try {
        await unauth.request('GET', '/health');
    } catch (err) {
        console.error(`\n${C.red}Cannot reach CyberWatch API at ${config.baseUrl}${C.reset}`);
        console.error(`${C.red}${err.message}${C.reset}`);
        console.error(
            `${C.yellow}Hint: Start the API locally (npm start -> port 3000) or via Docker ` +
                `(docker compose up -d -> --base-url http://localhost:5500).${C.reset}`
        );
        process.exit(1);
    }

    // ── 1. Health & OpenAPI Docs ──────────────────────────────────────────────
    runner.section('1. Health & Documentation');

    await runner.test('GET /health reports MongoDB and Redis healthy (200)', async () => {
        const res = await unauth.request('GET', '/health');
        assertStatus(res, 200, 'GET /health');
        assertJson(res, 'GET /health');
        assert(res.data.status === 'ok', `Expected status="ok", got "${res.data.status}"`);
        assert(res.data.dependencies?.mongodb === 'up', 'Expected mongodb="up"');
        assert(res.data.dependencies?.redis === 'up', 'Expected redis="up"');
        return `mongodb=${res.data.dependencies.mongodb}, redis=${res.data.dependencies.redis}`;
    });

    await runner.test('GET /api-docs/ serves Swagger UI HTML (200)', async () => {
        const res = await unauth.request('GET', '/api-docs/');
        assertStatus(res, 200, 'GET /api-docs/');
        const ct = res.headers.get('content-type') || '';
        assert(ct.includes('text/html'), `Expected text/html content-type, got "${ct}"`);
        assert(/swagger/i.test(res.rawText), 'Expected Swagger UI HTML content');
        return 'Swagger UI loaded';
    });

    await runner.test('GET /api-docs.json returns OpenAPI 3.0 spec (200)', async () => {
        const res = await unauth.request('GET', '/api-docs.json');
        assertStatus(res, 200, 'GET /api-docs.json');
        assertJson(res, 'GET /api-docs.json');
        assert(String(res.data.openapi || '').startsWith('3.'), 'Expected OpenAPI 3.x spec');
        assert(res.data.paths && res.data.paths['/logs'], 'Expected /logs path in OpenAPI spec');
        return `openapi=${res.data.openapi}`;
    });

    // ── 2. Authentication, Registration & Session ─────────────────────────────
    runner.section('2. Authentication & Session Management');

    await runner.test(`POST ${API_PREFIX}/register rejects invalid input (400)`, async () => {
        const res = await unauth.request('POST', `${API_PREFIX}/register`, {
            body: { name: 'A', username: 'x', password: '123', role: 'INVALID' },
        });
        assertStatus(res, 400, 'POST /register invalid');
        assertJson(res, 'POST /register invalid');
        assert(Array.isArray(res.data.details), 'Expected Zod validation details array');
        return `${res.data.details.length} validation issues`;
    });

    await runner.test(`POST ${API_PREFIX}/register provisions L3, L2, and L1 analysts (201)`, async () => {
        for (const role of ['L3', 'L2', 'L1']) {
            const res = await unauth.request('POST', `${API_PREFIX}/register`, {
                body: {
                    name: `Test ${role} Analyst`,
                    username: users[role],
                    password,
                    role,
                },
            });
            assertStatus(res, 201, `POST /register (${role})`);
            assertJson(res, `POST /register (${role})`);
            assert(res.data.analyst?.username === users[role], `Expected username ${users[role]}`);
            assert(Boolean(res.data.analyst?.id), `Expected analyst.id for ${role}`);
        }
        return `${users.L3}, ${users.L2}, ${users.L1}`;
    });

    await runner.test(`POST ${API_PREFIX}/register rejects duplicate username (409)`, async () => {
        const res = await unauth.request('POST', `${API_PREFIX}/register`, {
            body: {
                name: 'Duplicate Analyst',
                username: users.L1,
                password,
                role: 'L1',
            },
        });
        assertStatus(res, 409, 'POST /register duplicate');
        return '409 Conflict enforced';
    });

    state.l3LoggedIn = await runner.test(
        `POST ${API_PREFIX}/login authenticates L3 analyst and sets sid cookie (200)`,
        async () => {
            const res = await l3.request('POST', `${API_PREFIX}/login`, {
                body: { username: users.L3, password },
            });
            assertStatus(res, 200, 'POST /login (L3)');
            assertJson(res, 'POST /login (L3)');
            assert(res.data.analyst === users.L3, 'Expected analyst username in body');
            assert(Boolean(l3.getCookie('sid')), 'Expected sid HTTP cookie to be set');
            return 'sid cookie captured';
        }
    );

    state.l1LoggedIn = await runner.test(
        `POST ${API_PREFIX}/login authenticates L1 analyst and sets sid cookie (200)`,
        async () => {
            const res = await l1.request('POST', `${API_PREFIX}/login`, {
                body: { username: users.L1, password },
            });
            assertStatus(res, 200, 'POST /login (L1)');
            assert(Boolean(l1.getCookie('sid')), 'Expected sid HTTP cookie to be set');
            return 'sid cookie captured';
        }
    );

    state.l2LoggedIn = await runner.test(
        `POST ${API_PREFIX}/login authenticates L2 analyst and sets sid cookie (200)`,
        async () => {
            const res = await l2.request('POST', `${API_PREFIX}/login`, {
                body: { username: users.L2, password },
            });
            assertStatus(res, 200, 'POST /login (L2)');
            assert(Boolean(l2.getCookie('sid')), 'Expected sid HTTP cookie to be set');
            return 'sid cookie captured';
        }
    );

    if (config.skipLoginFailure) {
        runner.skip(`POST ${API_PREFIX}/login rejects bad credentials (401)`, '--skip-login-failure enabled');
    } else {
        await runner.test(`POST ${API_PREFIX}/login rejects invalid credentials (401)`, async () => {
            const res = await unauth.request('POST', `${API_PREFIX}/login`, {
                body: { username: users.L1, password: 'WrongPassword999!' },
            });
            assertStatus(res, 401, 'POST /login invalid credentials');
            return '401 Unauthorized';
        });
    }

    await runner.test(`GET ${API_PREFIX}/me rejects unauthenticated request (401)`, async () => {
        const res = await unauth.request('GET', `${API_PREFIX}/me`);
        assertStatus(res, 401, 'GET /me unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l3LoggedIn && state.l1LoggedIn) {
        await runner.test(
            `GET ${API_PREFIX}/me returns current analyst identity for L3 & L1 (200)`,
            async () => {
                const resL3 = await l3.request('GET', `${API_PREFIX}/me`);
                assertStatus(resL3, 200, 'GET /me (L3)');
                assertJson(resL3, 'GET /me (L3)');
                assert(resL3.data.logged_in === true, 'Expected logged_in=true for L3');
                assert(resL3.data.user?.role === 'L3', `Expected role=L3, got ${resL3.data.user?.role}`);

                const resL1 = await l1.request('GET', `${API_PREFIX}/me`);
                assertStatus(resL1, 200, 'GET /me (L1)');
                assert(resL1.data.user?.role === 'L1', `Expected role=L1, got ${resL1.data.user?.role}`);
                return `L3=${resL3.data.user.username}, L1=${resL1.data.user.username}`;
            }
        );
    } else {
        runner.skip(`GET ${API_PREFIX}/me returns current analyst identity (200)`, 'L3/L1 login failed');
    }

    // ── 3. Admin API Keys ─────────────────────────────────────────────────────
    runner.section('3. Admin API Key Management');

    await runner.test(`POST ${API_PREFIX}/admin/api-keys rejects unauthenticated request (401)`, async () => {
        const res = await unauth.request('POST', `${API_PREFIX}/admin/api-keys`, {
            body: { consumer_name: state.consumerName },
        });
        assertStatus(res, 401, 'POST /admin/api-keys unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn && state.l2LoggedIn) {
        await runner.test(
            `POST ${API_PREFIX}/admin/api-keys enforces L3 RBAC against L1 & L2 (403)`,
            async () => {
                const resL1 = await l1.request('POST', `${API_PREFIX}/admin/api-keys`, {
                    body: { consumer_name: 'Forbidden L1' },
                });
                assertStatus(resL1, 403, 'POST /admin/api-keys (L1)');

                const resL2 = await l2.request('POST', `${API_PREFIX}/admin/api-keys`, {
                    body: { consumer_name: 'Forbidden L2' },
                });
                assertStatus(resL2, 403, 'POST /admin/api-keys (L2)');
                return '403 Forbidden for L1 and L2';
            }
        );
    } else {
        runner.skip(`POST ${API_PREFIX}/admin/api-keys enforces L3 RBAC (403)`, 'L1/L2 login failed');
    }

    if (state.l3LoggedIn) {
        await runner.test(`POST ${API_PREFIX}/admin/api-keys issues cw_live_ key to L3 (201)`, async () => {
            const res = await l3.request('POST', `${API_PREFIX}/admin/api-keys`, {
                body: { consumer_name: state.consumerName },
            });
            assertStatus(res, 201, 'POST /admin/api-keys (L3)');
            assertJson(res, 'POST /admin/api-keys (L3)');
            assert(
                typeof res.data.key === 'string' && res.data.key.startsWith('cw_live_'),
                'Expected raw key starting with cw_live_'
            );
            assert(Boolean(res.data.prefix), 'Expected key prefix');
            state.mintedRawKey = res.data.key;
            if (!state.apiKey) {
                state.apiKey = res.data.key;
            }
            if (res.data.id || res.data._id) {
                state.mintedKeyId = res.data.id || res.data._id;
            }
            return `prefix=${res.data.prefix}`;
        });
    } else {
        runner.skip(`POST ${API_PREFIX}/admin/api-keys issues key to L3 (201)`, 'L3 login failed');
    }

    await runner.test(`GET ${API_PREFIX}/admin/api-keys rejects unauthenticated request (401)`, async () => {
        const res = await unauth.request('GET', `${API_PREFIX}/admin/api-keys`);
        assertStatus(res, 401, 'GET /admin/api-keys unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn) {
        await runner.test(`GET ${API_PREFIX}/admin/api-keys rejects L1 analyst (403)`, async () => {
            const res = await l1.request('GET', `${API_PREFIX}/admin/api-keys`);
            assertStatus(res, 403, 'GET /admin/api-keys (L1)');
            return '403 Forbidden';
        });
    }

    if (state.l3LoggedIn) {
        await runner.test(
            `GET ${API_PREFIX}/admin/api-keys lists key metadata without hashes (200)`,
            async () => {
                const res = await l3.request('GET', `${API_PREFIX}/admin/api-keys`);
                assertStatus(res, 200, 'GET /admin/api-keys (L3)');
                assertJson(res, 'GET /admin/api-keys (L3)');
                assert(Array.isArray(res.data), 'Expected array of API key metadata');
                const found = res.data.find((k) => k.consumer_name === state.consumerName);
                assert(Boolean(found), `Expected newly created consumer "${state.consumerName}" in list`);
                assert(
                    found.key_hash === undefined && found.key === undefined,
                    'Sensitive key material leaked'
                );
                return `${res.data.length} active key(s)`;
            }
        );
    } else {
        runner.skip(`GET ${API_PREFIX}/admin/api-keys lists key metadata (200)`, 'L3 login failed');
    }

    // ── 4. Log Ingestion & Asset Discovery ────────────────────────────────────
    runner.section('4. Log Ingestion & Asset Discovery');

    await runner.test(`POST ${API_PREFIX}/logs rejects missing and invalid API keys (401)`, async () => {
        const missing = await unauth.request('POST', `${API_PREFIX}/logs`, {
            body: { hostname: 'NO-KEY', ip_address: '10.0.0.1', event_type: 'Test', severity: 'Low' },
        });
        assertStatus(missing, 401, 'POST /logs missing API key');

        const invalid = await unauth.request('POST', `${API_PREFIX}/logs`, {
            headers: { Authorization: 'Bearer cw_live_invalid_0000000000000000' },
            body: { hostname: 'BAD-KEY', ip_address: '10.0.0.1', event_type: 'Test', severity: 'Low' },
        });
        assertStatus(invalid, 401, 'POST /logs invalid API key');
        return '401 enforced for missing & invalid Bearer keys';
    });

    if (state.apiKey) {
        const apiAuthHeader = { Authorization: `Bearer ${state.apiKey}` };

        await runner.test(`POST ${API_PREFIX}/logs rejects malformed log payload (400)`, async () => {
            const res = await unauth.request('POST', `${API_PREFIX}/logs`, {
                headers: apiAuthHeader,
                body: { invalid: 'payload' },
            });
            assertStatus(res, 400, 'POST /logs malformed payload');
            return '400 Bad Request';
        });

        await runner.test(
            `POST ${API_PREFIX}/logs ingests Winlogbeat, CEF, and Native JSON formats (201)`,
            async () => {
                const winRes = await unauth.request('POST', `${API_PREFIX}/logs`, {
                    headers: apiAuthHeader,
                    body: {
                        host: { hostname: state.hosts.win, ip: ['10.10.1.10'] },
                        event: { code: '4688', severity: 'low' },
                        process: { command_line: 'notepad.exe readme.txt' },
                        message: 'Benign Winlogbeat process creation',
                    },
                });
                assertStatus(winRes, 201, 'POST /logs (Winlogbeat)');
                assert(Boolean(winRes.data?.logId), 'Expected logId for Winlogbeat payload');

                const cefRes = await unauth.request('POST', `${API_PREFIX}/logs`, {
                    headers: apiAuthHeader,
                    body: {
                        raw: `CEF:0|Fortinet|FortiGate|7.0|Deny|Port scan|7|src=10.10.9.9 shost=${state.hosts.cef}`,
                    },
                });
                assertStatus(cefRes, 201, 'POST /logs (CEF)');
                assert(Boolean(cefRes.data?.logId), 'Expected logId for CEF payload');

                const nativeRes = await unauth.request('POST', `${API_PREFIX}/logs`, {
                    headers: apiAuthHeader,
                    body: {
                        hostname: state.hosts.native,
                        ip_address: '192.168.50.10',
                        event_type: 'Login_Info',
                        message: 'Native CyberWatch JSON test log',
                        severity: 'Low',
                    },
                });
                assertStatus(nativeRes, 201, 'POST /logs (Native JSON)');
                assert(Boolean(nativeRes.data?.logId), 'Expected logId for Native JSON payload');
                return `3 formats ingested`;
            }
        );

        await runner.test(
            `POST ${API_PREFIX}/logs triggers MITRE T1059.001, T1070.001, and 5x T1110 rules (201)`,
            async () => {
                const psRes = await unauth.request('POST', `${API_PREFIX}/logs`, {
                    headers: apiAuthHeader,
                    body: {
                        host: { hostname: state.hosts.ps, ip: ['10.10.1.25'] },
                        event: { code: '4688', severity: 'high' },
                        process: { command_line: 'powershell.exe -nop -w hidden -enc SQBFAFgA' },
                        message: 'Suspicious PowerShell execution',
                    },
                });
                assertStatus(psRes, 201, 'POST /logs (T1059.001)');

                const auditRes = await unauth.request('POST', `${API_PREFIX}/logs`, {
                    headers: apiAuthHeader,
                    body: {
                        host: { hostname: state.hosts.audit, ip: ['10.10.1.26'] },
                        event: { code: '1102', severity: 'critical' },
                        message: 'Windows audit log cleared',
                    },
                });
                assertStatus(auditRes, 201, 'POST /logs (T1070.001)');

                for (let i = 1; i <= 5; i += 1) {
                    const bfRes = await unauth.request('POST', `${API_PREFIX}/logs`, {
                        headers: apiAuthHeader,
                        body: {
                            host: { hostname: state.hosts.brute, ip: ['10.10.0.50'] },
                            event: { code: '4625', severity: 'high' },
                            message: `Failed logon attempt #${i}`,
                        },
                    });
                    assertStatus(bfRes, 201, `POST /logs (T1110 #${i})`);
                }
                return '7 correlation logs ingested';
            }
        );
    } else {
        runner.skip(`POST ${API_PREFIX}/logs ingests logs & triggers correlation`, 'No API key available');
    }

    await runner.test(`GET ${API_PREFIX}/logs rejects unauthenticated request (401)`, async () => {
        const res = await unauth.request('GET', `${API_PREFIX}/logs`);
        assertStatus(res, 401, 'GET /logs unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn) {
        await runner.test(`GET ${API_PREFIX}/logs returns ingested logs for L1+ (200)`, async () => {
            const res = await l1.request('GET', `${API_PREFIX}/logs`);
            assertStatus(res, 200, 'GET /logs (L1)');
            assertJson(res, 'GET /logs (L1)');
            assert(Array.isArray(res.data), 'Expected logs array');
            if (state.apiKey) {
                assert(
                    res.data.some((l) => l.event_type === 'Firewall_Deny'),
                    'Expected CEF Firewall_Deny log in GET /logs'
                );
            }
            return `${res.data.length} log(s) returned`;
        });
    } else {
        runner.skip(`GET ${API_PREFIX}/logs returns ingested logs (200)`, 'L1 login failed');
    }

    await runner.test(`GET ${API_PREFIX}/assets rejects unauthenticated request (401)`, async () => {
        const res = await unauth.request('GET', `${API_PREFIX}/assets`);
        assertStatus(res, 401, 'GET /assets unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn) {
        await runner.test(
            `GET ${API_PREFIX}/assets returns auto-discovered assets for L1+ (200)`,
            async () => {
                const res = await l1.request('GET', `${API_PREFIX}/assets`);
                assertStatus(res, 200, 'GET /assets (L1)');
                assertJson(res, 'GET /assets (L1)');
                assert(Array.isArray(res.data), 'Expected assets array');
                if (state.apiKey) {
                    const winAsset = res.data.find((a) => a.hostname === state.hosts.win.toLowerCase());
                    assert(
                        Boolean(winAsset),
                        `Expected auto-discovered asset "${state.hosts.win.toLowerCase()}"`
                    );
                    state.firstAssetId = winAsset._id;
                } else if (res.data[0]) {
                    state.firstAssetId = res.data[0]._id;
                }
                return `${res.data.length} asset(s) returned`;
            }
        );
    } else {
        runner.skip(`GET ${API_PREFIX}/assets returns auto-discovered assets (200)`, 'L1 login failed');
    }

    // ── 5. Incident Lifecycle & RBAC ──────────────────────────────────────────
    runner.section('5. Incident Lifecycle & RBAC');

    await runner.test(`GET ${API_PREFIX}/incidents rejects unauthenticated request (401)`, async () => {
        const res = await unauth.request('GET', `${API_PREFIX}/incidents`);
        assertStatus(res, 401, 'GET /incidents unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn) {
        await runner.test(
            `GET ${API_PREFIX}/incidents lists correlated incidents for L1+ (200)`,
            async () => {
                const res = await l1.request('GET', `${API_PREFIX}/incidents`);
                assertStatus(res, 200, 'GET /incidents (L1)');
                assertJson(res, 'GET /incidents (L1)');
                assert(Array.isArray(res.data), 'Expected incidents array');

                if (state.apiKey) {
                    const findByHost = (hostname, ruleId) =>
                        res.data.find(
                            (inc) =>
                                inc.rule_id === ruleId &&
                                (inc.asset_id?.hostname === hostname.toLowerCase() ||
                                    String(inc.title || '')
                                        .toLowerCase()
                                        .includes(hostname.toLowerCase()))
                        );

                    const psInc = findByHost(state.hosts.ps, 'RULE_T1059_001_POWERSHELL');
                    const auditInc = findByHost(state.hosts.audit, 'RULE_T1070_001_LOG_CLEAR');
                    const bfInc = findByHost(state.hosts.brute, 'RULE_T1110_BRUTE_FORCE');

                    assert(Boolean(psInc), 'Expected correlated RULE_T1059_001_POWERSHELL incident');
                    assert(Boolean(auditInc), 'Expected correlated RULE_T1070_001_LOG_CLEAR incident');
                    assert(Boolean(bfInc), 'Expected correlated RULE_T1110_BRUTE_FORCE incident');

                    state.psIncidentId = psInc._id;
                    state.auditIncidentId = auditInc._id;
                    state.incidentsToCleanup.push(psInc._id, auditInc._id, bfInc._id);
                } else if (res.data[0]) {
                    state.psIncidentId = res.data[0]._id;
                    state.auditIncidentId = res.data[1]?._id || res.data[0]._id;
                }
                return `${res.data.length} incident(s) returned`;
            }
        );
    } else {
        runner.skip(`GET ${API_PREFIX}/incidents lists incidents (200)`, 'L1 login failed');
    }

    await runner.test(`POST ${API_PREFIX}/incidents rejects unauthenticated request (401)`, async () => {
        const res = await unauth.request('POST', `${API_PREFIX}/incidents`, {
            body: { title: 'Unauth Incident', description: 'Should fail', severity: 'Low' },
        });
        assertStatus(res, 401, 'POST /incidents unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn) {
        await runner.test(`POST ${API_PREFIX}/incidents creates a manual incident (201)`, async () => {
            const payload = {
                title: `Manual Endpoint Test ${runId}`,
                description: 'Created by scripts/test-endpoints.js',
                severity: 'Medium',
            };
            if (state.firstAssetId) {
                payload.asset_id = state.firstAssetId;
            }
            const res = await l1.request('POST', `${API_PREFIX}/incidents`, { body: payload });
            assertStatus(res, 201, 'POST /incidents (L1)');
            assertJson(res, 'POST /incidents (L1)');
            assert(Boolean(res.data.incident?._id), 'Expected created incident._id');
            state.incidentsToCleanup.push(res.data.incident._id);
            if (!state.psIncidentId) state.psIncidentId = res.data.incident._id;
            return `id=${res.data.incident._id}`;
        });
    } else {
        runner.skip(`POST ${API_PREFIX}/incidents creates a manual incident (201)`, 'L1 login failed');
    }

    await runner.test(`GET ${API_PREFIX}/incidents/:id rejects unauthenticated request (401)`, async () => {
        const targetId = state.psIncidentId || '000000000000000000000000';
        const res = await unauth.request('GET', `${API_PREFIX}/incidents/${targetId}`);
        assertStatus(res, 401, 'GET /incidents/:id unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn && state.psIncidentId) {
        await runner.test(`GET ${API_PREFIX}/incidents/:id returns incident details (200)`, async () => {
            const res = await l1.request('GET', `${API_PREFIX}/incidents/${state.psIncidentId}`);
            assertStatus(res, 200, 'GET /incidents/:id (L1)');
            assertJson(res, 'GET /incidents/:id (L1)');
            assert(res.data._id === state.psIncidentId, `Expected _id=${state.psIncidentId}`);
            return `status=${res.data.status}`;
        });

        await runner.test(`GET ${API_PREFIX}/incidents/:id rejects invalid ObjectId (400)`, async () => {
            const res = await l1.request('GET', `${API_PREFIX}/incidents/not-a-valid-id`);
            assertStatus(res, 400, 'GET /incidents/:id invalid id');
            return '400 Bad Request';
        });
    } else {
        runner.skip(`GET ${API_PREFIX}/incidents/:id`, 'No incident ID or L1 login failed');
    }

    await runner.test(`PATCH ${API_PREFIX}/incidents/:id rejects unauthenticated request (401)`, async () => {
        const targetId = state.psIncidentId || '000000000000000000000000';
        const res = await unauth.request('PATCH', `${API_PREFIX}/incidents/${targetId}`, {
            body: { status: 'In Progress' },
        });
        assertStatus(res, 401, 'PATCH /incidents/:id unauthenticated');
        return '401 Unauthorized';
    });

    if (state.l1LoggedIn && state.l2LoggedIn && state.l3LoggedIn && state.psIncidentId) {
        await runner.test(
            `PATCH ${API_PREFIX}/incidents/:id enforces L2+ RBAC and input validation (403/400)`,
            async () => {
                const forbidden = await l1.request('PATCH', `${API_PREFIX}/incidents/${state.psIncidentId}`, {
                    body: { status: 'In Progress' },
                });
                assertStatus(forbidden, 403, 'PATCH /incidents/:id (L1)');

                const badId = await l3.request('PATCH', `${API_PREFIX}/incidents/not-a-valid-id`, {
                    body: { status: 'In Progress' },
                });
                assertStatus(badId, 400, 'PATCH /incidents/:id invalid id');

                const emptyBody = await l3.request('PATCH', `${API_PREFIX}/incidents/${state.psIncidentId}`, {
                    body: {},
                });
                assertStatus(emptyBody, 400, 'PATCH /incidents/:id empty body');
                return '403 RBAC + 400 validation verified';
            }
        );

        await runner.test(
            `PATCH ${API_PREFIX}/incidents/:id transitions Open -> In Progress (L2) -> Resolved (L3) (200)`,
            async () => {
                const toInProgress = await l2.request(
                    'PATCH',
                    `${API_PREFIX}/incidents/${state.psIncidentId}`,
                    {
                        body: { status: 'In Progress' },
                    }
                );
                assertStatus(toInProgress, 200, 'PATCH /incidents/:id (L2 -> In Progress)');
                assert(toInProgress.data?.status === 'In Progress', 'Expected status="In Progress"');

                const toResolved = await l3.request(
                    'PATCH',
                    `${API_PREFIX}/incidents/${state.psIncidentId}`,
                    {
                        body: { status: 'Resolved' },
                    }
                );
                assertStatus(toResolved, 200, 'PATCH /incidents/:id (L3 -> Resolved)');
                assert(toResolved.data?.status === 'Resolved', 'Expected status="Resolved"');
                return 'Open -> In Progress -> Resolved';
            }
        );

        await runner.test(
            `PATCH ${API_PREFIX}/incidents/:id rejects invalid FSM transition Resolved -> In Progress (400)`,
            async () => {
                const res = await l3.request('PATCH', `${API_PREFIX}/incidents/${state.psIncidentId}`, {
                    body: { status: 'In Progress' },
                });
                assertStatus(res, 400, 'PATCH /incidents/:id invalid FSM transition');
                return '400 Bad Request';
            }
        );
    } else {
        runner.skip(
            `PATCH ${API_PREFIX}/incidents/:id lifecycle & RBAC`,
            'Missing incident ID or role login'
        );
    }

    await runner.test(
        `PUT ${API_PREFIX}/incidents/:id/escalate rejects unauthenticated request (401)`,
        async () => {
            const targetId = state.auditIncidentId || '000000000000000000000000';
            const res = await unauth.request('PUT', `${API_PREFIX}/incidents/${targetId}/escalate`, {
                body: { escalation_reason: 'Unauthenticated check' },
            });
            assertStatus(res, 401, 'PUT /incidents/:id/escalate unauthenticated');
            return '401 Unauthorized';
        }
    );

    if (state.l1LoggedIn && state.l2LoggedIn && state.auditIncidentId) {
        await runner.test(
            `PUT ${API_PREFIX}/incidents/:id/escalate enforces L2+ RBAC and validation (403/400)`,
            async () => {
                const forbidden = await l1.request(
                    'PUT',
                    `${API_PREFIX}/incidents/${state.auditIncidentId}/escalate`,
                    {
                        body: { escalation_reason: 'L1 forbidden check' },
                    }
                );
                assertStatus(forbidden, 403, 'PUT /incidents/:id/escalate (L1)');

                const badId = await l2.request('PUT', `${API_PREFIX}/incidents/invalid-id/escalate`, {
                    body: { escalation_reason: 'Bad id check' },
                });
                assertStatus(badId, 400, 'PUT /incidents/:id/escalate invalid id');

                const blankReason = await l2.request(
                    'PUT',
                    `${API_PREFIX}/incidents/${state.auditIncidentId}/escalate`,
                    {
                        body: { escalation_reason: '   ' },
                    }
                );
                assertStatus(blankReason, 400, 'PUT /incidents/:id/escalate blank reason');
                return '403 RBAC + 400 validation verified';
            }
        );

        await runner.test(
            `PUT ${API_PREFIX}/incidents/:id/escalate escalates incident for L2+ (200)`,
            async () => {
                const res = await l2.request(
                    'PUT',
                    `${API_PREFIX}/incidents/${state.auditIncidentId}/escalate`,
                    {
                        body: { escalation_reason: 'Automated endpoint test escalation' },
                    }
                );
                assertStatus(res, 200, 'PUT /incidents/:id/escalate (L2)');
                assertJson(res, 'PUT /incidents/:id/escalate (L2)');
                assert(res.data.incident?.status === 'Escalated', 'Expected status="Escalated"');
                return 'Escalated';
            }
        );
    } else {
        runner.skip(`PUT ${API_PREFIX}/incidents/:id/escalate`, 'Missing incident ID or L1/L2 login');
    }

    await runner.test(
        `DELETE ${API_PREFIX}/incidents/:id rejects unauthenticated request (401)`,
        async () => {
            const targetId = state.psIncidentId || '000000000000000000000000';
            const res = await unauth.request('DELETE', `${API_PREFIX}/incidents/${targetId}`);
            assertStatus(res, 401, 'DELETE /incidents/:id unauthenticated');
            return '401 Unauthorized';
        }
    );

    if (state.l1LoggedIn && state.l2LoggedIn && state.l3LoggedIn) {
        const targetId = state.psIncidentId || '000000000000000000000000';

        await runner.test(
            `DELETE ${API_PREFIX}/incidents/:id enforces L3 RBAC, validation, and 404 (403/400/404)`,
            async () => {
                const resL1 = await l1.request('DELETE', `${API_PREFIX}/incidents/${targetId}`);
                assertStatus(resL1, 403, 'DELETE /incidents/:id (L1)');

                const resL2 = await l2.request('DELETE', `${API_PREFIX}/incidents/${targetId}`);
                assertStatus(resL2, 403, 'DELETE /incidents/:id (L2)');

                const badId = await l3.request('DELETE', `${API_PREFIX}/incidents/not-a-valid-id`);
                assertStatus(badId, 400, 'DELETE /incidents/:id invalid id');

                const notFound = await l3.request(
                    'DELETE',
                    `${API_PREFIX}/incidents/000000000000000000000000`
                );
                assertStatus(notFound, 404, 'DELETE /incidents/:id non-existent id');
                return '403, 400, 404 verified';
            }
        );

        if (state.incidentsToCleanup.length > 0) {
            await runner.test(
                `DELETE ${API_PREFIX}/incidents/:id deletes created incidents as L3 (200)`,
                async () => {
                    const uniqueIds = [...new Set(state.incidentsToCleanup)];
                    for (const id of uniqueIds) {
                        const res = await l3.request('DELETE', `${API_PREFIX}/incidents/${id}`);
                        assertStatus(res, 200, `DELETE /incidents/${id} (L3)`);
                        assertJson(res, `DELETE /incidents/${id}`);
                        assert(res.data.deletedId === id, `Expected deletedId=${id}`);
                    }
                    return `${uniqueIds.length} incident(s) deleted`;
                }
            );
        } else {
            runner.skip(
                `DELETE ${API_PREFIX}/incidents/:id deletes incident (200)`,
                'No test incidents created'
            );
        }
    } else {
        runner.skip(`DELETE ${API_PREFIX}/incidents/:id RBAC & delete`, 'Role logins failed');
    }

    // ── 6. Admin API Key Revocation ───────────────────────────────────────────
    runner.section('6. Admin API Key Revocation');

    await runner.test(
        `DELETE ${API_PREFIX}/admin/api-keys rejects unauthenticated request (401)`,
        async () => {
            const res = await unauth.request(
                'DELETE',
                `${API_PREFIX}/admin/api-keys/000000000000000000000000`
            );
            assertStatus(res, 401, 'DELETE /admin/api-keys unauthenticated');
            return '401 Unauthorized';
        }
    );

    if (state.l1LoggedIn) {
        await runner.test(`DELETE ${API_PREFIX}/admin/api-keys enforces L3 RBAC (403)`, async () => {
            const res = await l1.request('DELETE', `${API_PREFIX}/admin/api-keys/000000000000000000000000`);
            assertStatus(res, 403, 'DELETE /admin/api-keys (L1)');
            return '403 Forbidden';
        });
    }

    if (state.l3LoggedIn) {
        await runner.test(
            `DELETE ${API_PREFIX}/admin/api-keys/:id revokes key or returns JSON 404`,
            async () => {
                const revokeId = state.mintedKeyId || '000000000000000000000000';
                const expectedStatus = state.mintedKeyId ? 200 : 404;

                const withIdRes = await l3.request('DELETE', `${API_PREFIX}/admin/api-keys/${revokeId}`);
                assertJson(withIdRes, `DELETE /admin/api-keys/${revokeId}`);
                assertStatus(withIdRes, expectedStatus, `DELETE /admin/api-keys/${revokeId}`);

                if (state.mintedKeyId && state.mintedRawKey) {
                    const blocked = await unauth.request('POST', `${API_PREFIX}/logs`, {
                        headers: { Authorization: `Bearer ${state.mintedRawKey}` },
                        body: {
                            hostname: 'REVOKED-KEY-TEST',
                            ip_address: '10.0.0.99',
                            event_type: 'Test',
                            severity: 'Low',
                        },
                    });
                    assertStatus(blocked, 401, 'POST /logs with revoked API key');
                }

                return state.mintedKeyId ? 'Key revoked and verified 401' : 'JSON 404 for unknown ID';
            }
        );

        await runner.test(
            `DELETE ${API_PREFIX}/admin/api-keys (mounted path) returns JSON response for L3`,
            async () => {
                const res = await l3.request(
                    'DELETE',
                    `${API_PREFIX}/admin/api-keys/000000000000000000000000`
                );
                assertJson(res, 'DELETE /admin/api-keys (L3)');
                assertStatus(res, [200, 400, 404], 'DELETE /admin/api-keys (L3)');
                return `HTTP ${res.status}`;
            }
        );
    } else {
        runner.skip(`DELETE ${API_PREFIX}/admin/api-keys (L3)`, 'L3 login failed');
    }

    // ── 7. Logout & Redis Session Invalidation ────────────────────────────────
    runner.section('7. Logout & Session Invalidation');

    if (state.l1LoggedIn) {
        const previousL1Cookie = l1.cookieHeader();

        await runner.test(
            `POST ${API_PREFIX}/logout clears sid cookie and invalidates Redis session (200 -> 401)`,
            async () => {
                const res = await l1.request('POST', `${API_PREFIX}/logout`);
                assertStatus(res, 200, 'POST /logout (L1)');
                assertJson(res, 'POST /logout (L1)');
                assert(
                    res.setCookies.some((c) => /^sid=;/i.test(c) || /max-age=0/i.test(c)),
                    'Expected Set-Cookie clearing sid'
                );

                // Explicitly replay the old sid cookie to verify server-side Redis deletion
                const replay = await unauth.request('GET', `${API_PREFIX}/me`, {
                    headers: { Cookie: previousL1Cookie },
                });
                assertStatus(replay, 401, 'GET /me with invalidated sid cookie');
                return 'Cookie cleared & Redis session evicted';
            }
        );
    } else {
        await runner.test(
            `POST ${API_PREFIX}/logout handles unauthenticated call cleanly (200)`,
            async () => {
                const res = await unauth.request('POST', `${API_PREFIX}/logout`);
                assertStatus(res, 200, 'POST /logout unauthenticated');
                return '200 OK';
            }
        );
    }

    if (state.l2LoggedIn || state.l3LoggedIn) {
        await runner.test(`POST ${API_PREFIX}/logout cleans up L2 & L3 sessions (200)`, async () => {
            if (state.l2LoggedIn) {
                const resL2 = await l2.request('POST', `${API_PREFIX}/logout`);
                assertStatus(resL2, 200, 'POST /logout (L2)');
            }
            if (state.l3LoggedIn) {
                const resL3 = await l3.request('POST', `${API_PREFIX}/logout`);
                assertStatus(resL3, 200, 'POST /logout (L3)');
            }
            return 'Cleanup complete';
        });
    }

    const allPassed = runner.printSummary(Date.now() - suiteStart);
    process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
    console.error(`${C.red}Unexpected runner error: ${err.stack || err.message}${C.reset}`);
    process.exit(1);
});
