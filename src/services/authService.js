const Analyst = require('../models/analyst');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const { redis, isRedisReady } = require('../config/redis');

const SESSION_TTL_SECONDS = 8 * 60 * 60;

const SESSION_PREFIX = 'cw:session:';

/**
 * Authenticates an Analyst and generates a signed JWT.
 */
exports.loginAnalyst = async (username, rawPassword) => {
    // 1. Locate the analyst in the database
    const analyst = await Analyst.findOne({ username }).select('+password'); //+select('+password') to bypass selecting password restriction in Model set by select:false.
    if (!analyst) {
        throw new Error('Invalid username or password.');
    }

    // 2. Compare the provided plaintext password against the stored hash
    const isMatch = await bcrypt.compare(rawPassword, analyst.password);
    if (!isMatch) {
        throw new Error('Invalid username or password.');
    }

    if (isRedisReady()) {
        //Generating a hash for sessionID.
        const sessionId = crypto.randomBytes(32).toString('hex');
        const sessionData = {
            id: analyst._id.toString(),
            username: analyst.username,
            role: analyst.role,
        };
        //Setting cw:session:<id> key in redis for cahing session with a TTL of 8 hours(standard shift).
        await redis.set(
            `${SESSION_PREFIX}${sessionId}`,
            JSON.stringify(sessionData),
            'EX',
            SESSION_TTL_SECONDS
        );

        return { analyst, sessionId }; //returning sessionId instead of token to avoid exposing sensitive data.
    }
};
