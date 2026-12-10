const env = require('./env.js');
const Redis = require('ioredis');

const isTest = env.NODE_ENV === 'test';
const redisUrl = env.REDIS_URL || 'redis://127.0.0.1:6379';
const parsedTestDb = Number.parseInt(env.REDIS_TEST_DB || '1', 10);
const testDb = Number.isFinite(parsedTestDb) ? parsedTestDb : 1;

const redis = new Redis(redisUrl, {
    db: isTest ? testDb : 0,
    maxRetriesPerRequest: 2,
    connectTimeout: 5000,
    retryStrategy(times) {
        if (isTest && times > 3) return null;
        return Math.min(times * 200, 2000);
    },
});

redis.on('connect', () => {
    if (!isTest) {
        console.log('[Redis] Connected');
    }
});

redis.on('error', (err) => {
    if (!isTest) {
        console.error('[Redis] Error:', err.message);
    }
});

function isRedisReady() {
    return redis.status === 'ready';
}

async function closeRedis() {
    if (redis.status === 'end') return;
    try {
        await redis.quit();
    } catch (_) {
        redis.disconnect();
    }
}
const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local member = ARGV[3]
local threshold = tonumber(ARGV[4])
local cutoff = now - windowMs

-- 1. Prune events older than the trailing window
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)

-- 2. Insert this logId scored by its timestamp (ms)
redis.call('ZADD', key, now, member)

-- 3. Refresh key TTL so idle host keys self-clean
redis.call('PEXPIRE', key, windowMs)

-- 4. Count remaining events inside the active window
local count = redis.call('ZCARD', key)

if count >= threshold then
  local logIds = redis.call('ZRANGE', key, 0, -1)
  redis.call('DEL', key)
  return { 1, count, logIds }
end

return { 0, count, {} }
`;

redis.defineCommand('evaluateSlidingWindow', {
    numberOfKeys: 1,
    lua: SLIDING_WINDOW_LUA,
});

module.exports = { redis, isRedisReady, closeRedis };
