const express = require("express");
const rateLimit = require("express-rate-limit");
const {createKey, listKeys,revokeKey} = require('../controllers/apiKeyController.js');
const adminRouter = express.Router();
const {requireAuth , requireRole} = require('../middleware/authMiddleware.js');

const adminApiKeysLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per window
});

adminRouter.post('/api-keys', adminApiKeysLimiter, requireAuth, requireRole('L3'), createKey);

adminRouter.get('/api-keys',adminApiKeysLimiter,requireAuth,requireRole('L3'),listKeys);

adminRouter.delete('/api-keys',adminApiKeysLimiter,requireAuth,requireRole('L3'),revokeKey);


module.exports = adminRouter;

