// src/config/env.js
const { z } = require('zod');

const isProd = process.env.NODE_ENV === 'production';

const requiredInProd = (schema, devDefault) => (isProd ? schema : schema.default(devDefault));

const envSchema = z.object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),

    MONGO_URI: requiredInProd(
        z.string().regex(/^mongodb(\+srv)?:\/\//, 'must start with mongodb:// or mongodb+srv://'),
        'mongodb://127.0.0.1:27017/cyberwatch'
    ),
    REDIS_URL: requiredInProd(
        z.string().regex(/^rediss?:\/\//, 'must start with redis:// or rediss://'),
        'redis://127.0.0.1:6379'
    ),
    REDIS_TEST_DB: z.coerce.number().int().min(0).max(15).default(1),

    CSRF_SECRET: requiredInProd(
        z.string().min(32, 'must be at least 32 characters'),
        'dev-only-csrf-secret-not-for-production-use'
    ),

    ORIGIN: requiredInProd(z.string(), 'http://localhost:3000')
        .transform((s) =>
            s
                .split(',')
                .map((o) => o.trim())
                .filter(Boolean)
        )
        .pipe(z.array(z.url()).min(1)),
});

const result = envSchema.safeParse(process.env);

if (!result.success) {
    console.error(' Invalid environment configuration:');
    for (const issue of result.error.issues) {
        console.error(`   - ${issue.path.join('.') || '(root)'}: ${issue.message}`);
    }
    process.exit(1);
}

module.exports = Object.freeze(result.data);
