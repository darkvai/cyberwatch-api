// eslint.config.js
const js = require('@eslint/js');
const globals = require('globals');
const jest = require('eslint-plugin-jest');
const prettier = require('eslint-config-prettier');

module.exports = [
    { ignores: ['node_modules/', 'coverage/', 'logstash/', 'tests/load/'] },

    js.configs.recommended,

    {
        files: ['**/*.js'],
        languageOptions: {
            ecmaVersion: 'latest',
            sourceType: 'commonjs',
            globals: { ...globals.node },
        },
        rules: {
            'no-unused-vars': [
                'error',
                {
                    argsIgnorePattern: '^_|^next$',
                    caughtErrorsIgnorePattern: '^_',
                    ignoreRestSiblings: true, // allows: const { maxAge, ...rest } = obj
                },
            ],
            eqeqeq: ['error', 'always', { null: 'ignore' }],
            'prefer-const': 'error',
            'no-var': 'error',
            'no-console': 'off',
        },
    },

    {
        files: ['tests/**/*.js'],
        ...jest.configs['flat/recommended'],
        languageOptions: { globals: { ...globals.node, ...globals.jest } },
    },

    prettier,
];
