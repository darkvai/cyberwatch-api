const { doubleCsrf } = require('csrf-csrf');
const env = require('../config/env.js');

const isProd = env.NODE_ENV === 'production';

const { invalidCsrfTokenError, generateCsrfToken, doubleCsrfProtection } = doubleCsrf({
    getSecret: () => env.CSRF_SECRET,
    getSessionIdentifier: (req) =>
        req.cookies?.sid || (req.ip ? req.ip.replace(/^::ffff:/, '') : 'anonymous'),
    cookieName: isProd ? '__Host-cw.x-csrf-token' : 'cw.x-csrf-token',
    cookieOptions: {
        httpOnly: false,
        sameSite: 'strict',
        secure: isProd,
        path: '/',
    },
    size: 64,
    ignoredMethods: ['GET', 'HEAD', 'OPTIONS'],
    getTokenFromRequest: (req) => req.headers['x-csrf-token'],
});

// Wrapper that skips CSRF for stateless M2M Bearer API key ingestion
const csrfProtection = (req, res, next) => {
    const authHeader = req.headers.authorization || '';
    const isLogIngestion = req.method === 'POST' && req.path === '/v1/cyberwatch/logs';

    if (isLogIngestion && authHeader.startsWith('Bearer cw_live_')) {
        return next();
    }
    return doubleCsrfProtection(req, res, (err) => {
        if (err === invalidCsrfTokenError || err?.code === 'EBADCSRFTOKEN') {
            return res.status(403).json({
                error: 'Invalid or missing CSRF token',
            });
        }
        return next(err);
    });
};

module.exports = {
    csrfProtection,
    generateCsrfToken,
};
