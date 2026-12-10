// src/validators/cyberwatchSchemas.js
const { z } = require('zod');

// Reusable MongoDB ObjectId validator (prevents CastError 500s on invalid :id)
const objectIdSchema = z.string().regex(/^[0-9a-fA-F]{24}$/, 'Invalid resource ID format');

// --- Auth ---
exports.registerSchema = {
    body: z.object({
        name: z.string().trim().min(2).max(80),
        username: z
            .string()
            .trim()
            .min(3)
            .max(40)
            .regex(/^[a-zA-Z0-9_.-]+$/),
        password: z.string().min(8).max(128),
        role: z.enum(['L1', 'L2', 'L3']).optional(),
    }),
};

exports.loginSchema = {
    body: z.object({
        username: z.string().trim().min(1, 'Username is required').max(64),
        password: z.string().min(1, 'Password is required').max(128),
    }),
};

// --- Admin API Keys ---
exports.createApiKeySchema = {
    body: z.object({
        consumer_name: z.string().trim().min(2).max(80),
        scopes: z
            .array(z.enum(['logs:write', 'logs:read']))
            .default(['logs:write'])
            .optional(),
    }),
};

exports.revokeApiKeySchema = {
    params: z.object({
        id: objectIdSchema,
    }),
};

// --- Incidents ---
exports.updateIncidentSchema = {
    params: z.object({
        id: objectIdSchema,
    }),
    body: z
        .object({
            status: z.enum(['Open', 'In Progress', 'Resolved', 'Flagged', 'Escalated']).optional(),
            assigned_tier: z.enum(['L1', 'L2', 'L3']).optional(),
            notes: z.string().trim().max(1000).optional(),
            __v: z.number().int().nonnegative().optional(),
        })
        .refine((data) => Object.keys(data).length > 0, {
            message: 'At least one updatable field must be provided',
        }),
};

exports.incidentIdParamSchema = {
    params: z.object({
        id: objectIdSchema,
    }),
};

exports.escalateIncidentSchema = {
    params: z.object({
        id: objectIdSchema,
    }),
    body: z.object({
        escalation_reason: z.string().trim().max(1000),
    }),
};

exports.createIncidentSchema = {
    body: z.object({
        title: z.string().trim().min(2).max(200),
        description: z.string().trim().min(1).max(2000),
        severity: z.enum(['Low', 'Medium', 'High', 'Critical']),
        tags: z.array(z.string().trim().max(50)).max(20).optional(),
    }),
};
