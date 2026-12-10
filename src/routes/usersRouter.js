const express = require('express');
const usersRouter = express.Router();
const env = require('../config/env');
const { requireAuth, requireRole } = require('../middleware/authMiddleware.js');
const { login_post, logout_post } = require('../controllers/authController.js');
const { createAnalyst } = require('../controllers/analystController.js');
const { RedisStore } = require('rate-limit-redis');
const { redis } = require('../config/redis.js');
const rateLimit = require('express-rate-limit');
const { validate } = require('../middleware/inputValidation.js');
const { registerSchema, loginSchema } = require('../validators/inputSchemas.js');

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 5,
    message: { error: 'Too many login attempts from this IP, please try again after 15 minutes' },
    standardHeaders: true,
    legacyHeaders: false,
    passOnStoreError: false,
    skip: () => env.NODE_ENV === 'test' && process.env.TEST_RATE_LIMIT !== 'true',
    store: new RedisStore({
        prefix: 'cw:rl:login:',
        sendCommand: (command, ...args) => redis.call(command, ...args),
    }),
});

usersRouter.post('/login', loginLimiter, validate(loginSchema), login_post);
usersRouter.post('/register', requireAuth, requireRole('L3'), validate(registerSchema), createAnalyst);

usersRouter.post('/logout', logout_post);

// === PROTECTED ROUTES (Cookie Required) ===

usersRouter.get('/me', requireAuth, (req, res) => {
    // We update this to use the JWT payload attached by the middleware
    res.json({ logged_in: true, user: req.analyst });
});

module.exports = usersRouter;
