const express = require('express');
const rateLimit = require('express-rate-limit');
const assetRouter = express.Router();
const {getAllAssets} = require('../controllers/assetController.js');
const {requireAuth,requireRole} = require('../middleware/authMiddleware.js');

const assetRouteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
});

assetRouter.get('/',assetRouteLimiter,requireAuth,requireRole('L1','L2','L3'),getAllAssets);
module.exports = assetRouter;