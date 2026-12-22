const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const net = require('node:net');

const { createServerApp } = require('../server');

function sendMaskedWsFrame(socket, opcode, payloadBuf) {
    const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
    const mask = crypto.randomBytes(4);
    const len = payload.length;
    let header;
    if (len < 126) {
        header = Buffer.alloc(6);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = 0x80 | len;
        mask.copy(header, 2);
    } else {
        header = Buffer.alloc(8);
        header[0] = 0x80 | (opcode & 0x0f);
        header[1] = 0x80 | 126;
        header.writeUInt16BE(len, 2);
        mask.copy(header, 4);
    }
    const masked = Buffer.from(payload);
    for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i % 4];
    socket.write(Buffer.concat([header, masked]));
}

function decodeServerWsFrames(buf) {
    const frames = [];
    let pos = 0;
    while (pos + 2 <= buf.length) {
        const opcode = buf[pos] & 0x0f;
        let len = buf[pos + 1] & 0x7f;
        let hdrLen = 2;
        if (len === 126) {
            if (pos + 4 > buf.length) break;
            len = buf.readUInt16BE(pos + 2);
            hdrLen = 4;
        }
        if (pos + hdrLen + len > buf.length) break;
        frames.push({ opcode, payload: buf.subarray(pos + hdrLen, pos + hdrLen + len) });
        pos += hdrLen + len;
    }
    return { frames, remaining: buf.subarray(pos) };
}

function connectWs(port, pathWithQuery, token) {
    return new Promise((resolve, reject) => {
        const socket = net.createConnection({ host: '127.0.0.1', port });
        const key = crypto.randomBytes(16).toString('base64');
        let raw = Buffer.alloc(0);
        let upgraded = false;
        const incoming = [];
        const waiters = [];

        const flushWaiters = () => {
            while (waiters.length > 0) {
                const { pred, res } = waiters[0];
                const idx = incoming.findIndex(pred);
                if (idx >= 0) {
                    waiters.shift();
                    res(incoming.splice(idx, 1)[0]);
                } else {
                    break;
                }
            }
        };

        socket.on('connect', () => {
            const headers = [
                `GET ${pathWithQuery} HTTP/1.1`,
                `Host: 127.0.0.1:${port}`,
                'Upgrade: websocket',
                'Connection: Upgrade',
                `Sec-WebSocket-Key: ${key}`,
                'Sec-WebSocket-Version: 13',
            ];
            if (token) headers.push(`Authorization: Bearer ${token}`);
            socket.write(headers.join('\r\n') + '\r\n\r\n');
        });

        socket.on('data', (chunk) => {
            raw = Buffer.concat([raw, chunk]);
            if (!upgraded) {
                const sep = raw.indexOf('\r\n\r\n');
                if (sep < 0) return;
                const head = raw.subarray(0, sep).toString('utf8');
                if (!head.startsWith('HTTP/1.1 101')) {
                    socket.destroy();
                    return reject(new Error(head.split('\r\n')[0]));
                }
                const expectedAccept = crypto
                    .createHash('sha1')
                    .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
                    .digest('base64');
                const acceptMatch = /Sec-WebSocket-Accept:\s*([^\r\n]+)/i.exec(head);
                if (!acceptMatch || acceptMatch[1].trim() !== expectedAccept) {
                    socket.destroy();
                    return reject(new Error(`Invalid Sec-WebSocket-Accept: ${acceptMatch?.[1]} != ${expectedAccept}`));
                }
                upgraded = true;
                raw = raw.subarray(sep + 4);
                resolve({
                    socket,
                    sendBinary: (buf) => sendMaskedWsFrame(socket, 0x2, buf),
                    sendJson: (obj) => sendMaskedWsFrame(socket, 0x1, Buffer.from(JSON.stringify(obj), 'utf8')),
                    nextFrame: (pred, timeoutMs = 4000) => {
                        const existingIdx = incoming.findIndex(pred);
                        if (existingIdx >= 0) return Promise.resolve(incoming.splice(existingIdx, 1)[0]);
                        return new Promise((res, rej) => {
                            const timer = setTimeout(() => rej(new Error('WS frame timeout')), timeoutMs);
                            waiters.push({
                                pred,
                                res: (f) => { clearTimeout(timer); res(f); },
                            });
                        });
                    },
                });
            }
            if (upgraded && raw.length > 0) {
                const parsed = decodeServerWsFrames(raw);
                raw = parsed.remaining;
                incoming.push(...parsed.frames);
                flushWaiters();
            }
        });
        socket.on('error', reject);
    });
}

test('dev-only two-client audio relay enforces auth, invites, exchanges bidirectional PCM, pauses, and discloses non-Agora mode', async () => {
    const prevEnv = { ...process.env };
    process.env.APP_ID = '';
    process.env.APP_CERTIFICATE = '';
    process.env.SESSION_TOKEN_SECRET = 'dev-relay-test-secret-32-byte-hex!';
    process.env.CALLING_APP_KEY = 'dev-relay-app-key';
    process.env.ALLOW_DEV_MOCK_AUTH = 'false';

    const { app } = createServerApp();
    const server = http.createServer(app);
    app.locals.attachWebSockets(server);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;

    let wsA;
    let wsB;
    try {
        // 1. Unauthenticated /agora/token still returns 401 and /dev/call/invite returns 401
        const unauthInvite = await fetch(`${base}/dev/call/invite`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ channelName: 'gx_445566', calleeId: 'callee-b' }),
        });
        assert.equal(unauthInvite.status, 401);

        // 2. Two independent clients authenticate
        const authA = await (await fetch(`${base}/auth/session`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-calling-app-key': process.env.CALLING_APP_KEY },
            body: JSON.stringify({ participantId: 'caller-a' }),
        })).json();
        const authB = await (await fetch(`${base}/auth/session`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-calling-app-key': process.env.CALLING_APP_KEY },
            body: JSON.stringify({ participantId: 'callee-b' }),
        })).json();
        const authC = await (await fetch(`${base}/auth/session`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-calling-app-key': process.env.CALLING_APP_KEY },
            body: JSON.stringify({ participantId: 'intruder-c' }),
        })).json();

        // Production /agora/token STILL refuses cleanly with 503 AGORA_NOT_CONFIGURED (never fabricated)
        const agoraRes = await fetch(`${base}/agora/token?channelName=gx_445566&uid=${authA.rtcUid}`, {
            headers: { Authorization: `Bearer ${authA.sessionToken}` },
        });
        assert.equal(agoraRes.status, 503);

        // 3. Invite -> Pending -> Accept flow
        const inv = await (await fetch(`${base}/dev/call/invite`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authA.sessionToken}` },
            body: JSON.stringify({ channelName: 'gx_445566', calleeId: 'callee-b' }),
        })).json();
        assert.equal(inv.status, 'RINGING');
        assert.equal(inv.provider, 'DEV_ONLY_AUDIO_RELAY_NOT_PRODUCTION_AGORA');

        const pendingB = await (await fetch(`${base}/dev/call/pending`, {
            headers: { Authorization: `Bearer ${authB.sessionToken}` },
        })).json();
        assert.equal(pendingB.calls.length, 1);
        assert.equal(pendingB.calls[0].channelName, 'gx_445566');

        const acceptB = await (await fetch(`${base}/dev/call/accept`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authB.sessionToken}` },
            body: JSON.stringify({ channelName: 'gx_445566' }),
        })).json();
        assert.equal(acceptB.status, 'ACTIVE');

        // 4. Reject unauthenticated WebSocket upgrade
        await assert.rejects(() => connectWs(port, '/ws/dev-call-audio?channel=gx_445566', ''), /401 Unauthorized/);

        // 5. Connect Client A and Client B WebSockets and exchange bidirectional binary PCM frames
        wsA = await connectWs(port, '/ws/dev-call-audio?channel=gx_445566', authA.sessionToken);
        wsB = await connectWs(port, '/ws/dev-call-audio?channel=gx_445566', authB.sessionToken);

        // 3rd client rejected (room capacity 2)
        await assert.rejects(() => connectWs(port, '/ws/dev-call-audio?channel=gx_445566', authC.sessionToken), /403 Forbidden/);

        const pcmFromA = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
        const pcmFromB = Buffer.from([9, 10, 11, 12, 13, 14, 15, 16]);
        wsA.sendBinary(pcmFromA);
        const rxAtB = await wsB.nextFrame((f) => f.opcode === 0x2);
        assert.deepEqual(rxAtB.payload, pcmFromA);

        wsB.sendBinary(pcmFromB);
        const rxAtA = await wsA.nextFrame((f) => f.opcode === 0x2);
        assert.deepEqual(rxAtA.payload, pcmFromB);

        // 6. Pause & End receipts
        const pauseRes = await (await fetch(`${base}/dev/call/pause`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authB.sessionToken}` },
            body: JSON.stringify({ channelName: 'gx_445566' }),
        })).json();
        assert.equal(pauseRes.accepted, true);
        assert.equal(pauseRes.status, 'PAUSED');
        assert.equal(pauseRes.provider, 'DEV_ONLY_AUDIO_RELAY_NOT_PRODUCTION_AGORA');

        // 7. Directive 025 Phase 6: Open lab invite ('*') & /dev/call/status check
        const openInv = await (await fetch(`${base}/dev/call/invite`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authA.sessionToken}` },
            body: JSON.stringify({ channelName: 'gx_open01', calleeId: '*' }),
        })).json();
        assert.equal(openInv.status, 'RINGING');
        const pendingOpenB = await (await fetch(`${base}/dev/call/pending`, {
            headers: { Authorization: `Bearer ${authB.sessionToken}` },
        })).json();
        assert.ok(pendingOpenB.calls.some((c) => c.channelName === 'gx_open01'));
        const statusOpen = await (await fetch(`${base}/dev/call/status?channel=gx_open01`, {
            headers: { Authorization: `Bearer ${authB.sessionToken}` },
        })).json();
        assert.equal(statusOpen.call.status, 'RINGING');
    } finally {
        wsA?.socket?.destroy();
        wsB?.socket?.destroy();
        app.locals.stopBackgroundTasks();
        await new Promise((r) => server.close(r));
        process.env = prevEnv;
    }
});

test('Directive 025 Phase 9: dev_companion stores only SHA-256 pairing keys, migrates legacy keys, and enforces single-use', async () => {
    const fs = require('node:fs');
    const os = require('node:os');
    const path = require('node:path');
    const express = require('express');
    const { createDevCompanionRouter } = require('../routes/dev_companion');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'susagi-comp-test-'));
    const storeFile = path.join(tmpDir, 'dev_companion_store.json');
    const legacyCode = 'SG-TEST-1234';
    const legacyHash = crypto.createHash('sha256').update(legacyCode).digest('hex');
    fs.writeFileSync(storeFile, JSON.stringify({
        enrollments: {},
        pairings: {
            [legacyCode]: {
                pairingCodeHash: legacyHash,
                ownerUid: 'legacy-owner',
                contactId: 'tc-legacy',
                contactLabel: 'Legacy Synthetic',
                createdAtMs: Date.now() - 1000,
                expiresAtMs: Date.now() + 60000,
                redeemedAtMs: Date.now() - 500,
                revokedAtMs: null,
            },
        },
        recipientSessions: {},
        alerts: [],
    }), 'utf8');

    const app = express();
    app.use(express.json());
    const auth = (req, _res, next) => { req.user = { uid: 'sender-u1' }; next(); };
    app.use(createDevCompanionRouter({ authVerifier: auth, dataPath: storeFile }));
    const server = http.createServer(app);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
        // Legacy plaintext key migrated to hash-only key on startup
        const afterMig = JSON.parse(fs.readFileSync(storeFile, 'utf8'));
        assert.equal(Object.keys(afterMig.pairings).some((k) => k.startsWith('SG-')), false);
        assert.ok(afterMig.pairings[legacyHash]);

        // Enroll new code -> disk stores ONLY SHA-256 hash key
        const enr = await (await fetch(`${base}/api/dev/companion/enroll`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contactLabel: 'Priya Synthetic', synthetic: true, explicitConsent: true }),
        })).json();
        assert.ok(enr.pairingCode && enr.pairingCode.startsWith('SG-'));
        const onDiskRaw = fs.readFileSync(storeFile, 'utf8');
        assert.equal(onDiskRaw.includes(enr.pairingCode), false, 'Plaintext pairing code must NOT persist on disk');

        // Single-use pairing succeeds once and rejects replay with 409
        const p1 = await fetch(`${base}/api/dev/companion/pair`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pairingCode: enr.pairingCode, clientId: 'edge-01' }),
        });
        assert.equal(p1.status, 200);
        const p2 = await fetch(`${base}/api/dev/companion/pair`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pairingCode: enr.pairingCode, clientId: 'edge-02' }),
        });
        assert.equal(p2.status, 409);
    } finally {
        await new Promise((r) => server.close(r));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
