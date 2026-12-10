const express = require('express');
const rateLimit = require('express-rate-limit');
const { createKey, listKeys, revokeKey } = require('../controllers/apiKeyController.js');
const adminRouter = express.Router();
const { requireAuth, requireRole } = require('../middleware/authMiddleware.js');
const { validate } = require('../middleware/inputValidation.js');
const { createApiKeySchema, revokeApiKeySchema } = require('../validators/inputSchemas.js');

const adminApiKeysLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // limit each IP to 100 requests per window
});

adminRouter.post(
    '/api-keys',
    adminApiKeysLimiter,
    requireAuth,
    requireRole('L3'),
    validate(createApiKeySchema),
    createKey
);

adminRouter.get('/api-keys', adminApiKeysLimiter, requireAuth, requireRole('L3'), listKeys);

adminRouter.delete(
    '/api-keys/:id',
    adminApiKeysLimiter,
    requireAuth,
    requireRole('L3'),
    validate(revokeApiKeySchema),
    revokeKey
);

module.exports = adminRouter;
