const loadEnv = (vars) => {
    const saved = process.env;
    process.env = { ...vars };
    const exit = jest.spyOn(process, 'exit').mockImplementation(() => {
        throw new Error('exit');
    });
    const log = jest.spyOn(console, 'error').mockImplementation(() => {});
    try {
        let env;
        jest.isolateModules(() => {
            env = require('../../src/config/env');
        });
        return env;
    } finally {
        process.env = saved;
        exit.mockRestore();
        log.mockRestore();
    }
};

describe('environment validation', () => {
    test('development gets safe defaults', () => {
        const env = loadEnv({ NODE_ENV: 'development' });
        expect(env.PORT).toBe(3000);
        expect(env.ORIGIN).toEqual(['http://localhost:3000']);
    });

    test('splits a comma-separated ORIGIN into an array (F12)', () => {
        const env = loadEnv({ NODE_ENV: 'test', ORIGIN: 'http://a.com, http://b.com' });
        expect(env.ORIGIN).toEqual(['http://a.com', 'http://b.com']);
    });

    test('production without CSRF_SECRET refuses to start', () => {
        expect(() =>
            loadEnv({
                NODE_ENV: 'production',
                MONGO_URI: 'mongodb://db/cw',
                REDIS_URL: 'redis://r:6379',
                ORIGIN: 'https://app.example.com',
            })
        ).toThrow('exit');
    });

    test('rejects a non-Mongo MONGO_URI', () => {
        expect(() => loadEnv({ NODE_ENV: 'test', MONGO_URI: 'postgres://db/cw' })).toThrow('exit');
    });
});
