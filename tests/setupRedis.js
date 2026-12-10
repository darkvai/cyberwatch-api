// tests/setupRedis.js
const { redis, isRedisReady, closeRedis } = require('../src/config/redis');

async function flushTestDbSafely() {
    const expectedDb = Number.parseInt(process.env.REDIS_TEST_DB || '1', 10);
    if (process.env.NODE_ENV === 'test' && redis.options.db === expectedDb && isRedisReady()) {
        await redis.flushdb();
    }
}

beforeAll(async () => {
    // Ensure the ioredis socket is ready before the first test runs
    if (redis.status !== 'ready') {
        await redis.ping();
    }
    await flushTestDbSafely();
});

afterAll(async () => {
    if (redis.status === 'ready') {
        await flushTestDbSafely();
    }
    if (redis.status !== 'end' && redis.status !== 'close') {
        await closeRedis();
    }
});
