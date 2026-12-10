import http from 'k6/http';
import { check, sleep } from 'k6';
import { Trend, Counter, Rate } from 'k6/metrics';

const BASE_URL = __ENV.BASE_URL || 'http://localhost:5500';
const API_BASE = `${BASE_URL}/v1/cyberwatch`;
const PRE_MINTED_KEY = __ENV.API_KEY || '';
const ADMIN_USERNAME = __ENV.ADMIN_USER || `k6_l3_${Date.now()}`;
const ADMIN_PASSWORD = __ENV.ADMIN_PASS || 'K6LoadTest123!';

// Custom Track B telemetry metrics
const ingestLatency = new Trend('cw_ingest_latency_ms', true);
const ingestErrorRate = new Rate('cw_ingest_error_rate');
const t1110Sent = new Counter('cw_t1110_events_sent');
const t1059Sent = new Counter('cw_t1059_events_sent');

export const options = {
    scenarios: {
        // 1. Sustained ingestion + 150 req/s burst across 25 simulated endpoints (Winlogbeat + CEF)
        telemetry_stream: {
            executor: 'ramping-arrival-rate',
            exec: 'ingestBaselineTraffic',
            startRate: 20,
            timeUnit: '1s',
            preAllocatedVUs: 30,
            maxVUs: 100,
            stages: [
                { target: 50, duration: '15s' }, // Warm-up (populates cw:apikey:* cache)
                { target: 100, duration: '25s' }, // Sustained SOC load
                { target: 150, duration: '20s' }, // Peak burst
                { target: 20, duration: '10s' }, // Cool-down
            ],
        },

        // 2. Concurrent MITRE correlation + deduplication check (Redis ZSET T1110 + single-event T1059.001)
        mitre_attack_burst: {
            executor: 'per-vu-iterations',
            exec: 'simulateMitreAttacks',
            vus: 5,
            iterations: 3, // 3 waves per host -> verifies deduplication (alert_count increments)
            startTime: '10s',
            maxDuration: '60s',
        },
    },

    thresholds: {
        http_req_failed: ['rate<0.01'],
        cw_ingest_error_rate: ['rate<0.01'],
        cw_ingest_latency_ms: ['p(95)<150', 'p(99)<300'],
    },
};

function extractJwtCookie(res) {
    if (res.cookies && res.cookies.jwt && res.cookies.jwt.length > 0) {
        return `jwt=${res.cookies.jwt[0].value}`;
    }
    const setCookie = res.headers['Set-Cookie'] || res.headers['set-cookie'] || '';
    const match = String(setCookie).match(/jwt=([^;]+)/);
    return match ? `jwt=${match[1]}` : '';
}

export function setup() {
    const runTag = `k6-${Date.now()}`;

    // 1. Verify API + MongoDB + Redis health before loading
    const healthRes = http.get(`${BASE_URL}/health`, { tags: { name: 'health_check' } });
    const healthOk = check(healthRes, {
        'health status is 200': (r) => r.status === 200,
        'mongodb and redis are up': (r) => {
            try {
                const body = r.json();
                return (
                    body.dependencies &&
                    body.dependencies.mongodb === 'up' &&
                    body.dependencies.redis === 'up'
                );
            } catch (_) {
                return false;
            }
        },
    });
    if (!healthOk) {
        throw new Error(`Pre-flight /health failed (${healthRes.status}): ${healthRes.body}`);
    }

    // 2. Provision L3 analyst (tolerates 409 if reusing an existing ADMIN_USER)
    const regRes = http.post(
        `${API_BASE}/register`,
        JSON.stringify({
            name: 'k6 Benchmark Admin',
            username: ADMIN_USERNAME,
            password: ADMIN_PASSWORD,
            role: 'L3',
        }),
        { headers: { 'Content-Type': 'application/json' }, tags: { name: 'setup_register' } }
    );
    if (regRes.status !== 201 && regRes.status !== 409) {
        throw new Error(`Setup /register failed (${regRes.status}): ${regRes.body}`);
    }

    // 3. Authenticate once and grab the HTTP-only JWT cookie manually
    const loginRes = http.post(
        `${API_BASE}/login`,
        JSON.stringify({ username: ADMIN_USERNAME, password: ADMIN_PASSWORD }),
        { headers: { 'Content-Type': 'application/json' }, tags: { name: 'setup_login' } }
    );
    const cookieHeader = extractJwtCookie(loginRes);
    if (loginRes.status !== 200 || !cookieHeader) {
        throw new Error(`Setup /login failed (${loginRes.status}): ${loginRes.body}`);
    }

    // 4. Use provided API_KEY or mint a fresh M2M key via L3 endpoint
    let apiKey = PRE_MINTED_KEY;
    if (!apiKey) {
        const keyRes = http.post(
            `${API_BASE}/admin/api-keys`,
            JSON.stringify({ consumer_name: `k6-trackb-${runTag}` }),
            {
                headers: {
                    'Content-Type': 'application/json',
                    Cookie: cookieHeader,
                },
                tags: { name: 'setup_mint_key' },
            }
        );
        if (keyRes.status !== 201) {
            throw new Error(`Setup /admin/api-keys failed (${keyRes.status}): ${keyRes.body}`);
        }
        apiKey = keyRes.json('key');
    }

    return { apiKey, cookieHeader, runTag };
}

function postLog(apiKey, payload, endpointTag) {
    const res = http.post(`${API_BASE}/logs`, JSON.stringify(payload), {
        headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${apiKey}`,
        },
        tags: { name: endpointTag },
    });

    ingestLatency.add(res.timings.duration);
    const ok = check(res, {
        'log ingested (201)': (r) => r.status === 201,
    });
    ingestErrorRate.add(!ok);
    return res;
}

// Scenario 1: Benign Winlogbeat + CEF Firewall Deny telemetry across 25 simulated hosts
export function ingestBaselineTraffic(data) {
    const hostIdx = ((__VU + __ITER) % 20) + 1;
    const fwIdx = ((__VU + __ITER) % 5) + 1;

    if (__ITER % 3 === 0) {
        const cefPayload = {
            raw: `CEF:0|Fortinet|FortiGate|7.0|Deny|Port scan ${data.runTag}|7|src=10.10.9.${hostIdx} shost=K6-FW-0${fwIdx}`,
        };
        postLog(data.apiKey, cefPayload, 'ingest_cef');
    } else {
        const winlogPayload = {
            host: { name: `K6-WKSTN-${String(hostIdx).padStart(2, '0')}`, ip: [`10.0.1.${hostIdx}`] },
            winlog: {
                event_id: 4688,
                event_data: {
                    NewProcessName: 'C:\\Windows\\System32\\notepad.exe',
                    CommandLine: 'notepad.exe notes.txt',
                },
            },
            message: `Benign process creation [${data.runTag}] #${__ITER}`,
        };
        postLog(data.apiKey, winlogPayload, 'ingest_winlog_benign');
    }
}

// Scenario 2: Trigger RULE_T1110_BRUTE_FORCE (5x 4625) and RULE_T1059_001_POWERSHELL (4688 -enc)
export function simulateMitreAttacks(data) {
    const bruteHost = `K6-T1110-HOST-0${__VU}`;
    const psHost = `K6-T1059-HOST-0${__VU}`;

    // 5 rapid Event ID 4625 failures -> crosses Redis ZSET threshold and atomically resets window
    for (let i = 1; i <= 5; i++) {
        const failedLogin = {
            host: { name: bruteHost, ip: [`10.20.0.${__VU}`] },
            winlog: {
                event_id: 4625,
                event_data: {
                    TargetUserName: 'Administrator',
                    IpAddress: `192.168.99.${__VU}`,
                },
            },
            message: `Brute force wave ${__ITER + 1} attempt ${i} [${data.runTag}]`,
        };
        postLog(data.apiKey, failedLogin, 'ingest_t1110');
        t1110Sent.add(1);
    }

    // 1 obfuscated PowerShell Event ID 4688 -> single-event JS fast-path rule
    const obfuscatedPs = {
        host: { name: psHost, ip: [`10.20.1.${__VU}`] },
        winlog: {
            event_id: 4688,
            event_data: {
                NewProcessName: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
                CommandLine:
                    'powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=',
            },
        },
        message: `Obfuscated PowerShell wave ${__ITER + 1} [${data.runTag}]`,
    };
    postLog(data.apiKey, obfuscatedPs, 'ingest_t1059');
    t1059Sent.add(1);

    sleep(0.5);
}

// Post-run audit: verify incident generation and deduplication counts
export function teardown(data) {
    const res = http.get(`${API_BASE}/incidents`, {
        headers: { Cookie: data.cookieHeader },
        tags: { name: 'teardown_incidents' },
    });

    if (res.status !== 200) {
        console.error(`[teardown] Failed to fetch incidents (${res.status}): ${res.body}`);
        return;
    }

    const parsed = res.json();
    const incidents = Array.isArray(parsed) ? parsed : parsed.incidents || parsed.data || [];

    let t1110Incidents = 0;
    let t1110AlertTotal = 0;
    let t1059Incidents = 0;
    let t1059AlertTotal = 0;

    for (const inc of incidents) {
        const tags = Array.isArray(inc.tags) ? inc.tags.join(',') : '';
        const title = `${inc.title || ''} ${inc.rule_id || ''} ${tags}`;
        const count = Number(inc.alert_count || 1);

        if (title.includes('T1110') || title.includes('Brute Force')) {
            t1110Incidents += 1;
            t1110AlertTotal += count;
        } else if (title.includes('T1059') || title.includes('PowerShell')) {
            t1059Incidents += 1;
            t1059AlertTotal += count;
        }
    }

    console.log('\n========== CyberWatch Track B Teardown Audit ==========');
    console.log(`Total Incidents in DB : ${incidents.length}`);
    console.log(
        `T1110 (Brute Force)   : ${t1110Incidents} unique incident(s) | ${t1110AlertTotal} deduplicated triggers (expected 5 hosts x 3 waves = 15 triggers)`
    );
    console.log(
        `T1059.001 (PowerShell): ${t1059Incidents} unique incident(s) | ${t1059AlertTotal} deduplicated triggers (expected 5 hosts x 3 waves = 15 triggers)`
    );
    console.log('=======================================================\n');
}
