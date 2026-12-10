// tests/integration/trackB.redis.test.js
// Must be required before app so CSRF_SECRET is set.
const { CSRF_HEADER, fetchCsrfToken } = require('../helpers/csrf');
const request = require('supertest');
const mongoose = require('mongoose');
const os = require('os');
const { MongoMemoryServer } = require('mongodb-memory-server');

const app = require('../../app');
const { redis } = require('../../src/config/redis');
const apiKeyService = require('../../src/services/apiKeyService');
const correlationEngine = require('../../src/services/correlationEngine');
const Incident = require('../../src/models/incident');

let mongoServer;
let mintedKey;

// Reuse your exact Winlogbeat 4625 payload shape from cyberwatch.e2e.test.js if validateLog requires additional fields
const makeFailedLoginLog = (idx) => ({
    host: { name: 'WIN-TRACKB-01' },
    winlog: {
        event_id: 4625,
        event_data: {
            TargetUserName: 'admin',
            IpAddress: '10.0.0.99',
        },
    },
    message: `Failed logon attempt #${idx}`,
});

beforeAll(async () => {
    mongoServer = await MongoMemoryServer.create();
    await mongoose.connect(mongoServer.getUri(), { runtimeAdapters: { os } });

    mintedKey = await apiKeyService.generateApiKey('TrackB-Jest');
}, 80000);

afterAll(async () => {
    if (mongoose.connection.readyState !== 0) {
        await mongoose.disconnect();
    }
    if (mongoServer) {
        await mongoServer.stop();
    }
}, 30000);
describe('Track B — Redis State Layer & Health Integration', () => {
    test('GET /health reports MongoDB and Redis up with HTTP 200', async () => {
        const res = await request(app).get('/health');

        expect(res.status).toBe(200);
        expect(res.body.status).toBe('ok');
        expect(res.body.dependencies).toEqual({
            mongodb: 'up',
            redis: 'up',
        });
    });

    test('POST /logs caches verified API key hash in Redis without storing raw secrets', async () => {
        const rawKey = mintedKey.rawKey || mintedKey.key;

        const res = await request(app)
            .post('/v1/cyberwatch/logs')
            .set('Authorization', `Bearer ${rawKey}`)
            .send(makeFailedLoginLog(1));

        expect([200, 201]).toContain(res.status);

        const cacheKeys = await redis.keys('cw:apikey:*');
        expect(cacheKeys).toHaveLength(1);

        const cachedPayload = await redis.get(cacheKeys[0]);
        const ttl = await redis.ttl(cacheKeys[0]);

        expect(cachedPayload).not.toContain(rawKey);
        expect(JSON.parse(cachedPayload)).toHaveProperty('consumer_name', 'TrackB-Jest');
        expect(ttl).toBeGreaterThan(0);
        expect(ttl).toBeLessThanOrEqual(300);
    });

    test('RULE_T1110_BRUTE_FORCE triggers on the 5th event and atomically resets the Redis ZSET window', async () => {
        await correlationEngine.resetState();
        await Incident.deleteMany({});
        const rawKey = mintedKey.rawKey || mintedKey.key;

        // Events 1..4 accumulate in Redis ZSET without opening an incident
        for (let i = 1; i <= 4; i++) {
            const res = await request(app)
                .post('/v1/cyberwatch/logs')
                .set('Authorization', `Bearer ${rawKey}`)
                .send(makeFailedLoginLog(i));
            expect([200, 201]).toContain(res.status);
        }

        const activeWinKeys = await redis.keys('cw:win:RULE_T1110_BRUTE_FORCE:*');
        expect(activeWinKeys).toHaveLength(1);
        expect(await redis.zcard(activeWinKeys[0])).toBe(4);
        expect(await Incident.countDocuments()).toBe(0);

        // Event 5 triggers correlation and atomically DELs the ZSET key
        const fifth = await request(app)
            .post('/v1/cyberwatch/logs')
            .set('Authorization', `Bearer ${rawKey}`)
            .send(makeFailedLoginLog(5));
        expect([200, 201]).toContain(fifth.status);

        expect(await redis.keys('cw:win:RULE_T1110_BRUTE_FORCE:*')).toHaveLength(0);
        const incidents = await Incident.find({});
        expect(incidents).toHaveLength(1);
        expect(incidents[0].related_logs).toHaveLength(5);
    });

    test('revoking an API key immediately evicts cw:apikey:* from Redis and rejects subsequent POST /logs', async () => {
        const rawKey = mintedKey.rawKey || mintedKey.key;
        const keyId = mintedKey._id || mintedKey.id || mintedKey.keyDoc?._id;

        // Ensure key is currently cached
        expect((await redis.keys('cw:apikey:*')).length).toBeGreaterThanOrEqual(1);

        await apiKeyService.revokeApiKey(keyId);

        expect(await redis.keys('cw:apikey:*')).toHaveLength(0);

        const blocked = await request(app)
            .post('/v1/cyberwatch/logs')
            .set('Authorization', `Bearer ${rawKey}`)
            .send(makeFailedLoginLog(6));
        expect(blocked.status).toBe(401);
    });

    test('loginLimiter enforces 429 on the 6th failed attempt using cw:rl:login:* in Redis', async () => {
        process.env.TEST_RATE_LIMIT = 'true';

        // CSRF runs app-wide before the limiter, so login attempts need a valid token or they 403
        // before ever being counted. Failed logins never set `sid`, so one pre-login (IP-bound)
        // token stays valid for all attempts on this agent.
        const agent = request.agent(app);
        const csrfToken = await fetchCsrfToken(agent);
        const attemptLogin = () =>
            agent
                .post('/v1/cyberwatch/login')
                .set(CSRF_HEADER, csrfToken)
                .send({ username: 'nonexistent', password: 'wrong' });

        try {
            for (let i = 1; i <= 5; i++) {
                const res = await attemptLogin();
                expect(res.status).toBe(401);
            }

            const locked = await attemptLogin();
            expect(locked.status).toBe(429);

            const rlKeys = await redis.keys('cw:rl:login:*');
            expect(rlKeys.length).toBeGreaterThanOrEqual(1);
        } finally {
            process.env.TEST_RATE_LIMIT = 'false';
        }
    });
});
