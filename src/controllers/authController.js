const { loginAnalyst } = require('../services/authService.js');
const env = require('../config/env.js');
const { redis, isRedisReady } = require('../config/redis');

const SESSION_MAX_AGE_MS = 8 * 60 * 60 * 1000; // 8 hours, matching Redis TTL
const SESSION_PREFIX = 'cw:session:';

const getSessionCookieOptions = () => ({
    httpOnly: true,
    sameSite: 'lax',
    secure: env.NODE_ENV === 'production',
    path: '/',
    maxAge: SESSION_MAX_AGE_MS,
});

module.exports.login_post = async (req, res) => {
    const { username, password } = req.body || {};

    if (!username || !password) {
        return res.status(400).json({ error: 'Username and password are required' });
    }

    if (isRedisReady()) {
        try {
            const result = await loginAnalyst(username, password);
            if (!result || !result.analyst || !result.sessionId) {
                return res.status(401).json({ error: 'Invalid credentials' });
            }

            const { analyst, sessionId } = result;

            res.cookie('sid', sessionId, getSessionCookieOptions());

            return res.status(200).json({
                message: 'Authentication successful',
                analyst: analyst.username,
            });
        } catch (error) {
            if (error.statusCode === 401 || /invalid|credentials|password|not found/i.test(error.message)) {
                return res.status(401).json({ error: 'Invalid credentials' });
            }

            console.error('Login Error Details:', error);
            return res.status(500).json({ error: 'Internal server error during login' });
        }
    } else {
        return res.status(503).json({ error: 'Service Unavailable: Session store not ready' });
    }
};

module.exports.logout_post = async (req, res) => {
    const sessionId = req.cookies?.sid;

    if (isRedisReady()) {
        try {
            if (sessionId) {
                await redis.del(`${SESSION_PREFIX}${sessionId}`);
            }
        } catch (error) {
            console.error('Logout Redis Cleanup Error:', error.message);
        }

        const { maxAge, ...clearOptions } = getSessionCookieOptions();
        res.clearCookie('sid', clearOptions);

        return res.status(200).json({ message: 'Logged out successfully' });
    } else {
        return res.status(503).json({ error: 'Service Unavailable: Session store not ready' });
    }
};
