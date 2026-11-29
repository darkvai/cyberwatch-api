const crypto = require('crypto');
const ApiKey = require('../models/ApiKey');
const { redis, isRedisReady } = require('../config/redis');

const API_KEY_PREFIX = 'cw:apikey:';
const API_KEY_TTL_SEC = 300;

function hashKey(rawKey) {
    return crypto.createHash('sha256').update(rawKey).digest('hex');
}



exports.generateApiKey = async (consumerName, scopes = ['logs:write']) => {

    const randomBytes = crypto.randomBytes(32).toString('hex');
    

    const rawKey = `cw_live_${randomBytes}`;
    
    const keyPrefix = rawKey.substring(0, 16);
    
    const keyHash = hashKey(rawKey);
    
    const newKey = new ApiKey({
        key_hash: keyHash,
        key_prefix: keyPrefix,
        consumer_name: consumerName,
        scopes: scopes
    });
    
    await newKey.save();
    

    return { id:newKey._id , rawKey, keyPrefix, consumerName };
};



exports.verifyApiKey = async (rawKey) => {
    const incomingHash = hashKey(rawKey);
    const cacheKey = `${API_KEY_PREFIX}${incomingHash}`;

    // 1. Redis cache hit (fail-open on Redis outage)
    if (isRedisReady()) {
        try {
            const cached = await redis.get(cacheKey);
            if (cached) {
                return JSON.parse(cached);
            }
        } catch (err) {
            console.warn('[Redis] API key cache read failed, falling back to MongoDB:', err.message);
        }
    }

    // 2. Cache miss -> MongoDB lookup matching your revoked_at schema
    const validKey = await ApiKey.findOne({
        key_hash: incomingHash,
        revoked_at: null
    }).lean();

    if (!validKey) {
        return null; // Never cache invalid or revoked keys
    }

    // Store safe metadata only (never raw cw_live_ keys or hashes)
    const metadata = {
        _id: String(validKey._id),
        consumer_name: validKey.consumer_name,
        scopes: validKey.scopes,
        key_prefix: validKey.key_prefix
    };

    if (isRedisReady()) {
        try {
            await redis.set(cacheKey, JSON.stringify(metadata), 'EX', API_KEY_TTL_SEC);
        } catch (err) {
            console.warn('[Redis] API key cache write failed:', err.message);
        }
    }

    return metadata;
};

exports.revokeApiKey = async (keyId) => {
    const revoked = await ApiKey.findByIdAndUpdate(
        keyId,
        { revoked_at: new Date() },
        { new: true }
    ).lean();

    if (revoked && revoked.key_hash && isRedisReady()) {
        try {
            await redis.del(`${API_KEY_PREFIX}${revoked.key_hash}`);
        } catch (err) {
            console.warn('[Redis] API key cache eviction failed:', err.message);
        }
    }

    return revoked;
};