const { redis, isRedisReady } = require('../config/redis');

const SESSION_PREFIX = 'cw:session:';

const requireAuth = async (req, res, next) => {
    //extracting session ID from cookies.
    const sessionID = req.cookies?.sid;
    if (isRedisReady()) {
        if (!sessionID) {
            return res.status(401).json({ error: 'Unauthorized: No session provided' });
        }
        try {
            //Querying session data from redis Cache.
            const session_raw = await redis.get(`${SESSION_PREFIX}${sessionID}`);
            if (!session_raw) {
                return res.status(401).json({ error: 'Unauthorized: Session expired or invalid' });
            }
            //Parsing the raw JSON cached session.
            const session = JSON.parse(session_raw);
            if (!session || !session.id || !session.username || !session.role) {
                return res.status(401).json({ error: 'Unauthorized: Malformed session' });
            }

            //Forwading req with session info.
            req.analyst = {
                id: session.id,
                username: session.username,
                role: session.role,
            };
            return next();
        } catch (error) {
            console.error('Session Verification Error:', error.message);
            return res.status(500).json({ error: 'Internal server error during authentication' });
        }
    } else {
        return res.status(503).json({ error: 'Service Unavailable: Session store not ready' });
    }
};

const requireRole = (...allowedRoles) => {
    return (req, res, next) => {
        // 1. Safety check: Ensure the token was decoded properly
        if (!req.analyst || !req.analyst.role) {
            return res.status(403).json({
                error: 'Forbidden: Role missing from session token. Please log in again.',
            });
        }

        // 2. Authorization check: Does their role exist in the allowed list?
        if (allowedRoles.includes(req.analyst.role)) {
            next(); // They have clearance, proceed to the controller
        } else {
            // 3. Rejection
            res.status(403).json({
                error: `Access Denied: Your current role (${req.analyst.role}) lacks the required clearance for this action.`,
            });
        }
    };
};

module.exports = { requireAuth, requireRole };
