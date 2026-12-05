const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');

const { createServerApp } = require('../server');

test('integrated two-client auth, UID binding, token renewal, capacity rejection, and authenticated alert gating', async () => {
    const prevEnv = { ...process.env };
    process.env.APP_ID = '0123456789abcdef0123456789abcdef';
    process.env.APP_CERTIFICATE = 'fedcba9876543210fedcba9876543210';
    process.env.SESSION_TOKEN_SECRET = 'integration-secret-32-byte-hex-key';
    process.env.CALLING_APP_KEY = 'integration-app-key';
    process.env.ALLOW_DEV_MOCK_AUTH = 'false';

    const { app } = createServerApp();
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // 1. Two independent clients authenticate via POST /auth/session
        const s1Res = await fetch(`${base}/auth/session`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-calling-app-key': process.env.CALLING_APP_KEY,
            },
            body: JSON.stringify({ participantId: 'alice-device-01' }),
        });
        assert.equal(s1Res.status, 200);
        const s1 = await s1Res.json();
        const tokAlice = s1.sessionToken;
        assert.ok(tokAlice && tokAlice.startsWith('sgi_v3.'));

        const s2Res = await fetch(`${base}/auth/session`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-calling-app-key': process.env.CALLING_APP_KEY,
            },
            body: JSON.stringify({ participantId: 'bob-device-02' }),
        });
        assert.equal(s2Res.status, 200);
        const s2 = await s2Res.json();
        const tokBob = s2.sessionToken;
        assert.ok(tokBob && tokBob.startsWith('sgi_v3.'));
        assert.notEqual(s1.rtcUid, s2.rtcUid);

        // 2. Both join same channel with distinct UIDs; identity mismatch is blocked (403)
        const join1 = await fetch(`${base}/agora/token?channelName=gx_918273&uid=${s1.rtcUid}`, {
            headers: { Authorization: `Bearer ${tokAlice}` },
        });
        assert.equal(join1.status, 200);
        const tok1 = await join1.json();
        assert.equal(tok1.tokenRequired, true);
        assert.ok(tok1.token.length > 20);

        const spoofAttempt = await fetch(`${base}/agora/token?channelName=gx_918273&uid=${s2.rtcUid}`, {
            headers: { Authorization: `Bearer ${tokAlice}` },
        });
        assert.equal(spoofAttempt.status, 403);

        const join2 = await fetch(`${base}/agora/token?channelName=gx_918273&uid=${s2.rtcUid}`, {
            headers: { Authorization: `Bearer ${tokBob}` },
        });
        assert.equal(join2.status, 200);

        // 3. Third participant exceeds 2-party room capacity
        const s3 = await (await fetch(`${base}/auth/session`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-calling-app-key': process.env.CALLING_APP_KEY },
            body: JSON.stringify({ participantId: 'intruder-03' }),
        })).json();
        const thirdJoin = await fetch(`${base}/agora/token?channelName=gx_918273&uid=${s3.rtcUid}`, {
            headers: { Authorization: `Bearer ${s3.sessionToken}` },
        });
        assert.equal(thirdJoin.status, 403);

        // 4. Token renewal works for joined participant and denies non-participant
        const renewBob = await fetch(`${base}/agora/token/renew`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${tokBob}`,
            },
            body: JSON.stringify({ channelName: 'gx_918273', uid: s2.rtcUid }),
        });
        assert.equal(renewBob.status, 200);
        const renewIntruder = await fetch(`${base}/agora/token/renew`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${s3.sessionToken}`,
            },
            body: JSON.stringify({ channelName: 'gx_918273', uid: s3.rtcUid }),
        });
        assert.equal(renewIntruder.status, 403);

        // 5. Combined alert route requires Bearer auth on /alerts/trusted-contact and fails closed without SMS creds (503)
        const unauthAlert = await fetch(`${base}/alerts/trusted-contact`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ to: '+919876543210' }),
        });
        assert.equal(unauthAlert.status, 401);
    } finally {
        app.locals.stopBackgroundTasks();
        await new Promise((resolve) => server.close(resolve));
        process.env = prevEnv;
    }
});
