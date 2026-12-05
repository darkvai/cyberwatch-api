// tests/helpers/csrf.js
// Shared CSRF helpers for Supertest integration tests.
//
// How CyberWatch CSRF works (src/middleware/csrf.js, csrf-csrf double-submit):
//   - GET /v1/cyberwatch/csrf-token sets the `cw.x-csrf-token` cookie and returns the same token in JSON.
//   - Every non-GET request must echo that token in the `x-csrf-token` header.
//   - The token is HMAC-bound to the session identifier: the client IP before login, the `sid` cookie after.
//     => a token fetched before login is INVALID after login; always fetch a fresh one.
//   - Requests carrying `Authorization: Bearer cw_live_...` skip CSRF (M2M ingestion).
//
// Requests must go through a `request.agent(app)` so the CSRF cookie (and sid) persist between calls.

// The app reads the secret lazily on each request; without it HMAC generation throws (500).
// Jest does not load .env, so provide a deterministic test secret.
process.env.CSRF_SECRET = process.env.CSRF_SECRET || 'cyberwatch-jest-csrf-secret-not-for-production';

const BASE = '/v1/cyberwatch';
const CSRF_HEADER = 'x-csrf-token';

/**
 * Fetches a CSRF token for the agent's current session (sets the CSRF cookie on the agent).
 * @param {import('supertest').SuperAgentTest} agent
 * @returns {Promise<string>}
 */
async function fetchCsrfToken(agent) {
    const res = await agent.get(`${BASE}/csrf-token`);
    if (res.status !== 200 || typeof res.body.csrfToken !== 'string') {
        throw new Error(`Could not obtain CSRF token (status ${res.status}): ${JSON.stringify(res.body)}`);
    }
    return res.body.csrfToken;
}

/**
 * Sends a state-changing request with a freshly fetched CSRF token.
 * Fetching per request keeps tests correct across login/logout, where the session identifier changes.
 *
 * @param {import('supertest').SuperAgentTest} agent
 * @param {'post'|'put'|'patch'|'delete'} method
 * @param {string} url
 * @param {object} [body]
 * @returns {Promise<import('supertest').Response>}
 */
async function csrfRequest(agent, method, url, body) {
    const token = await fetchCsrfToken(agent);
    const req = agent[method](url).set(CSRF_HEADER, token);
    return body === undefined ? await req : await req.send(body);
}

module.exports = { BASE, CSRF_HEADER, fetchCsrfToken, csrfRequest };
