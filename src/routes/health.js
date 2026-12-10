// src/routes/health.js
const express = require('express');
const mongoose = require('mongoose');
const { redis, isRedisReady } = require('../config/redis');

const router = express.Router();

router.get('/health', async (req, res) => {
    const mongoUp = mongoose.connection.readyState === 1;

    let redisUp = false;
    if (isRedisReady()) {
        try {
            const pong = await redis.ping();
            redisUp = pong === 'PONG';
        } catch (_) {
            redisUp = false;
        }
    }

    const healthy = mongoUp && redisUp;
    const status = healthy ? 'ok' : mongoUp ? 'degraded' : 'unhealthy';

    return res.status(healthy ? 200 : 503).json({
        status,
        uptime: Math.floor(process.uptime()),
        timestamp: new Date().toISOString(),
        dependencies: {
            mongodb: mongoUp ? 'up' : 'down',
            redis: redisUp ? 'up' : 'down',
        },
    });
});

module.exports = router;
