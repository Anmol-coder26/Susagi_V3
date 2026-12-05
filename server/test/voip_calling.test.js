const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createServerApp } = require('../server');

const TEST_APP_ID = '0123456789abcdef0123456789abcdef';
const TEST_APP_CERT = 'fedcba9876543210fedcba9876543210';
const TEST_APP_KEY = 'test-calling-app-key-32bytes-0001';
const TEST_SESSION_SECRET = 'test-session-hmac-secret-32bytes-0002';

async function startTestServer(overrides = {}) {
    const { app } = createServerApp({
        appId: TEST_APP_ID,
        appCertificate: TEST_APP_CERT,
        callingAppKey: TEST_APP_KEY,
        sessionTokenSecret: TEST_SESSION_SECRET,
        skipFirebaseInit: true,
        allowDevMockAuth: false,
        allowAppIdOnlyTesting: false,
        ...overrides
    });

    const server = await new Promise((resolve) => {
        const srv = http.createServer(app);
        srv.listen(0, '127.0.0.1', () => resolve(srv));
    });

    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    async function request(method, urlPath, { headers = {}, body } = {}) {
        const res = await fetch(`${baseUrl}${urlPath}`, {
            method,
            headers: {
                ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
                ...headers
            },
            body: body !== undefined ? JSON.stringify(body) : undefined
        });
        const text = await res.text();
        let json = null;
        try { json = JSON.parse(text); } catch (_e) {}
        return { status: res.status, json, text };
    }

    async function close() {
        app.locals.stopBackgroundTasks();
        await new Promise((resolve) => server.close(resolve));
    }

    return { app, baseUrl, request, close };
}

test('Unauthenticated requests to token, call, and alert routes are rejected with 401', async () => {
    const srv = await startTestServer();
    try {
        for (const [method, path] of [
            ['GET', '/agora/token?channelName=gx_123456'],
            ['POST', '/agora/token/renew'],
            ['POST', '/calls'],
            ['GET', '/calls/call_1/token'],
            ['POST', '/family/register'],
            ['POST', '/alerts/family'],
            ['POST', '/alerts/trusted-contact']
        ]) {
            const res = await srv.request(method, path, { body: method === 'POST' ? {} : undefined });
            assert.equal(res.status, 401, `${method} ${path} should reject unauthenticated access`);
            assert.equal(res.json.error, 'UNAUTHORIZED');
        }
    } finally {
        await srv.close();
    }
});

test('Missing APP_ID or APP_CERTIFICATE fails closed with 503 instead of empty-token fallback', async () => {
    const srvNoAppId = await startTestServer({ appId: '', appCertificate: '' });
    try {
        const sess = await srvNoAppId.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { deviceId: 'dev_a', participantId: 'user_a' }
        });
        assert.equal(sess.status, 200);
        const tok = await srvNoAppId.request('GET', '/agora/token?channelName=gx_111222', {
            headers: { Authorization: `Bearer ${sess.json.sessionToken}` }
        });
        assert.equal(tok.status, 503);
        assert.equal(tok.json.error, 'AGORA_NOT_CONFIGURED');
    } finally {
        await srvNoAppId.close();
    }

    const srvNoCert = await startTestServer({ appId: TEST_APP_ID, appCertificate: '' });
    try {
        const sess = await srvNoCert.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { deviceId: 'dev_b', participantId: 'user_b' }
        });
        const tok = await srvNoCert.request('GET', '/agora/token?channelName=gx_111222', {
            headers: { Authorization: `Bearer ${sess.json.sessionToken}` }
        });
        assert.equal(tok.status, 503);
        assert.equal(tok.json.error, 'AGORA_CERTIFICATE_REQUIRED');
    } finally {
        await srvNoCert.close();
    }
});

test('Room token issuance binds unique UIDs, enforces capacity/identity, clamps TTL, and renews cleanly', async () => {
    const srv = await startTestServer();
    try {
        const badSess = await srv.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': 'wrong-key' },
            body: { participantId: 'alice' }
        });
        assert.equal(badSess.status, 401);

        const sAlice = await srv.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { deviceId: 'pixel-a', participantId: 'alice_01' }
        });
        const sBob = await srv.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { deviceId: 'pixel-b', participantId: 'bob_02' }
        });
        const sEve = await srv.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { deviceId: 'pixel-e', participantId: 'eve_03' }
        });

        assert.notEqual(sAlice.json.rtcUid, sBob.json.rtcUid);

        // Invalid channel rejected
        const badChan = await srv.request('GET', '/agora/token?channelName=bad%20chan!', {
            headers: { Authorization: `Bearer ${sAlice.json.sessionToken}` }
        });
        assert.equal(badChan.status, 400);
        assert.equal(badChan.json.error, 'INVALID_CHANNEL_NAME');

        // Private call_* channel rejected on generic room endpoint
        const privChan = await srv.request('GET', '/agora/token?channelName=call_12345678', {
            headers: { Authorization: `Bearer ${sAlice.json.sessionToken}` }
        });
        assert.equal(privChan.status, 403);

        // UID spoofing rejected
        const spoofUid = await srv.request('GET', `/agora/token?channelName=gx_654321&uid=${sBob.json.rtcUid}`, {
            headers: { Authorization: `Bearer ${sAlice.json.sessionToken}` }
        });
        assert.equal(spoofUid.status, 403);
        assert.equal(spoofUid.json.error, 'UID_IDENTITY_MISMATCH');

        // Alice and Bob join gx_654321 with valid signed Agora tokens and clamped TTL
        const tAlice = await srv.request('GET', '/agora/token?channelName=gx_654321&ttlSeconds=99999', {
            headers: { Authorization: `Bearer ${sAlice.json.sessionToken}` }
        });
        assert.equal(tAlice.status, 200);
        assert.ok(tAlice.json.token.startsWith('007'));
        assert.equal(tAlice.json.uid, sAlice.json.rtcUid);
        assert.equal(tAlice.json.ttlSeconds, 3600);
        assert.equal(tAlice.json.tokenRequired, true);

        const tBob = await srv.request('GET', '/agora/token?channelName=gx_654321&ttlSeconds=10', {
            headers: { Authorization: `Bearer ${sBob.json.sessionToken}` }
        });
        assert.equal(tBob.status, 200);
        assert.ok(tBob.json.token.startsWith('007'));
        assert.equal(tBob.json.uid, sBob.json.rtcUid);
        assert.equal(tBob.json.ttlSeconds, 60);

        // Eve blocked when 2-participant room is full
        const tEve = await srv.request('GET', '/agora/token?channelName=gx_654321', {
            headers: { Authorization: `Bearer ${sEve.json.sessionToken}` }
        });
        assert.equal(tEve.status, 403);
        assert.equal(tEve.json.error, 'CHANNEL_CAPACITY_REACHED');

        // Eve blocked from renewing
        const renewEve = await srv.request('POST', '/agora/token/renew', {
            headers: { Authorization: `Bearer ${sEve.json.sessionToken}` },
            body: { channelName: 'gx_654321' }
        });
        assert.equal(renewEve.status, 403);

        // Bob renews successfully
        const renewBob = await srv.request('POST', '/agora/token/renew', {
            headers: { Authorization: `Bearer ${sBob.json.sessionToken}` },
            body: { channelName: 'gx_654321', uid: sBob.json.rtcUid }
        });
        assert.equal(renewBob.status, 200);
        assert.ok(renewBob.json.token.startsWith('007'));
        assert.equal(renewBob.json.uid, sBob.json.rtcUid);
    } finally {
        await srv.close();
    }
});

test('1:1 Call lifecycle enforces participant binding, unique RTC UIDs, and blocks ended-call token refresh', async () => {
    const srv = await startTestServer();
    try {
        const sAlice = await srv.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { participantId: 'caller_1' }
        });
        const sBob = await srv.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { participantId: 'callee_2' }
        });
        const sIntruder = await srv.request('POST', '/auth/session', {
            headers: { 'x-calling-app-key': TEST_APP_KEY },
            body: { participantId: 'intruder_3' }
        });

        await srv.request('POST', '/users/register', {
            headers: { Authorization: `Bearer ${sAlice.json.sessionToken}` },
            body: { phoneNumber: '+910000000001', displayName: 'Alice Test' }
        });
        await srv.request('POST', '/users/register', {
            headers: { Authorization: `Bearer ${sBob.json.sessionToken}` },
            body: { phoneNumber: '+910000000002', displayName: 'Bob Test' }
        });

        const callCreate = await srv.request('POST', '/calls', {
            headers: { Authorization: `Bearer ${sAlice.json.sessionToken}` },
            body: { calleeUid: 'callee_2' }
        });
        assert.equal(callCreate.status, 200);
        assert.ok(callCreate.json.rtcToken.startsWith('007'));
        assert.equal(callCreate.json.uid, sAlice.json.rtcUid);
        const callId = callCreate.json.callId;

        const intruderTok = await srv.request('GET', `/calls/${callId}/token`, {
            headers: { Authorization: `Bearer ${sIntruder.json.sessionToken}` }
        });
        assert.equal(intruderTok.status, 403);

        const bobTok = await srv.request('GET', `/calls/${callId}/token`, {
            headers: { Authorization: `Bearer ${sBob.json.sessionToken}` }
        });
        assert.equal(bobTok.status, 200);
        assert.equal(bobTok.json.uid, sBob.json.rtcUid);
        assert.notEqual(bobTok.json.uid, callCreate.json.uid);

        const acceptRes = await srv.request('POST', `/calls/${callId}/accept`, {
            headers: { Authorization: `Bearer ${sBob.json.sessionToken}` }
        });
        assert.equal(acceptRes.status, 200);

        const endRes = await srv.request('POST', `/calls/${callId}/end`, {
            headers: { Authorization: `Bearer ${sAlice.json.sessionToken}` }
        });
        assert.equal(endRes.status, 200);
        assert.equal(endRes.json.call.state, 'ENDED');

        const postEndTok = await srv.request('GET', `/calls/${callId}/token`, {
            headers: { Authorization: `Bearer ${sBob.json.sessionToken}` }
        });
        assert.equal(postEndTok.status, 409);
        assert.equal(postEndTok.json.error, 'CALL_INACTIVE');
    } finally {
        await srv.close();
    }
});
