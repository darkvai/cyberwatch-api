// src/services/correlationEngine.js

const env = require('../config/env.js');
const rules = require('../config/correlationRules');
const incidentService = require('./incidentService');
const { redis, isRedisReady } = require('../config/redis');

// Fail-open fallback if Redis is temporarily unavailable
const fallbackWindowStore = new Map();

function evaluateInMemoryFallback(key, now, savedLog, rule) {
    const entries = fallbackWindowStore.get(key) || [];
    entries.push({ time: now, logId: savedLog._id });

    const activeEntries = entries.filter((e) => now - e.time <= rule.windowMs);
    if (activeEntries.length >= rule.threshold) {
        fallbackWindowStore.delete(key);
        return activeEntries.map((e) => e.logId);
    }

    fallbackWindowStore.set(key, activeEntries);
    return null;
}

exports.evaluate = async (savedLog, assetId , hostname) => {
    const now = Date.now();

    // Find all rules that care about this specific event_type
    const matchingRules = rules.filter((r) => r.matchEvent === savedLog.event_type);
    if (matchingRules.length === 0) return;

    for (const rule of matchingRules) {
        // If the rule has a regex pattern, the log must match it
        if (rule.matchPattern && !rule.matchPattern.test(savedLog.command_line || '')) {
            continue;
        }

        // Fast path: single-event rules (e.g. T1059.001) skip Redis entirely
        if (rule.threshold <= 1) {
            await incidentService.createOrDedupeSystemIncident({
                rule,
                savedLog,
                assetId,
                logIds: [savedLog._id],
                hostname
            });
            continue;
        }

        const redisKey = `cw:win:${rule.id}:${String(assetId)}`;
        const member = savedLog._id != null
            ? String(savedLog._id)
            : `${now}:${Math.random().toString(36).slice(2, 10)}`;

        let triggeringLogIds = null;

        if (isRedisReady()) {
            try {
                const [triggered, , logIds] = await redis.evaluateSlidingWindow(
                    redisKey,
                    now,
                    rule.windowMs,
                    member,
                    rule.threshold
                );
                if (triggered === 1) {
                    triggeringLogIds = logIds;
                }
            } catch (err) {
                if (env.NODE_ENV !== 'test') {
                    console.error('[CorrelationEngine] Redis fallback triggered:', err.message);
                }
                triggeringLogIds = evaluateInMemoryFallback(redisKey, now, savedLog, rule);
            }
        } else {
            triggeringLogIds = evaluateInMemoryFallback(redisKey, now, savedLog, rule);
        }

        if (triggeringLogIds) {
            await incidentService.createOrDedupeSystemIncident({
                rule,
                savedLog,
                assetId,
                logIds: triggeringLogIds,
                hostname
            });
        }
    }
};

exports.resetState = async () => {
    fallbackWindowStore.clear();
    if (env.NODE_ENV === 'test' && isRedisReady()) {
        await redis.flushdb();
    }
};