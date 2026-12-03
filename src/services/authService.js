const Analyst = require('../models/analyst');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const { redis, isRedisReady } = require('../config/redis');

const SESSION_TTL_SECONDS = 8 * 60 * 60;

const SESSION_PREFIX = "cw:session:";

/**
 * Provisions a new Analyst account.
 * Typically restricted to L3 Lead Analysts via middleware.
 */
exports.registerAnalyst = async (username, rawPassword, role) => {

    const existingUser = await Analyst.findOne({ username });
    if (existingUser) {
        throw new Error('An analyst with this username already exists.');
    }



    // 2. Hash the password for secure storage
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(rawPassword, salt);

    // 3. Create and save the new analyst
    const newAnalyst = new Analyst({
        username: username,
        password: hashedPassword,
        role: role // Expected: 'L1', 'L2', or 'L3'
    });

    return await newAnalyst.save();
};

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

    if(isRedisReady()){
        //Generating a hash for sessionID.
        const sessionId = crypto.randomBytes(32).toString('hex');
        const sessionData = {
            id: analyst._id.toString(),
            username: analyst.username,
            role: analyst.role
    };
        //Setting cw:session:<id> key in redis for cahing session with a TTL of 8 hours(standard shift).
        await redis.set(`${SESSION_PREFIX}${sessionId}`,JSON.stringify(sessionData),'EX',SESSION_TTL_SECONDS);

        return { analyst, sessionId}; //returning sessionId instead of token to avoid exposing sensitive data.
    }

    
};