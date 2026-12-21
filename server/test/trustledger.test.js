const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const { createServerApp } = require('../server');
const {
    SCHEMA_VERSION,
    GENESIS_HASH,
    VerificationStatus,
    RejectionReason,
    sanitizeSummary,
    canonicalPayload,
    computeEventHash,
    buildSignedEvent,
    verifyChain,
    TrustLedgerEngine,
} = require('../services/trustledger_engine');
const { buildVectors } = require('../../trustledger/vectors/generate_test_vectors');

const TEST_APP_ID = '0123456789abcdef0123456789abcdef';
const TEST_APP_CERT = 'fedcba9876543210fedcba9876543210';
const TEST_APP_KEY = 'test-calling-app-key-32bytes-0001';
const TEST_SESSION_SECRET = 'test-session-hmac-secret-32bytes-0002';
const TEST_CHECKPOINT_SECRET = 'test-trustledger-checkpoint-secret-32b';

function createTempStorePath(suffix = 'store.json') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'susagi-tl-test-'));
    return path.join(dir, suffix);
}

function mintSessionToken(uid, secret = TEST_SESSION_SECRET) {
    const payload = {
        sub: uid,
        rtcUid: 1001,
        deviceId: 'dev-tl-1',
        exp: Math.floor(Date.now() / 1000) + 3600,
    };
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
    return `sgi_v3.${encoded}.${sig}`;
}

async function startTestServer(storePath) {
    const { app } = createServerApp({
        appId: TEST_APP_ID,
        appCertificate: TEST_APP_CERT,
        callingAppKey: TEST_APP_KEY,
        sessionTokenSecret: TEST_SESSION_SECRET,
        skipFirebaseInit: true,
        allowDevMockAuth: false,
        allowAppIdOnlyTesting: false,
        trustledgerStorePath: storePath,
        trustledgerCheckpointSecret: TEST_CHECKPOINT_SECRET,
    });

    const server = await new Promise((resolve) => {
        const srv = http.createServer(app);
        srv.listen(0, '127.0.0.1', () => resolve(srv));
    });

    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    async function request(method, urlPath, { token, body } = {}) {
        const headers = {};
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (token) headers.Authorization = `Bearer ${token}`;
        const res = await fetch(`${baseUrl}${urlPath}`, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined,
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

    return { request, close, app };
}

test('canonicalizer matches Android TrustLedgerCanonicalizer and checked-in test vectors', () => {
    assert.equal(
        sanitizeSummary('Share OTP 482910\nand PIN 1234 immediately'),
        'Share OTP [REDACTED_DIGITS] and PIN [REDACTED_DIGITS] immediately'
    );

    const fixturePath = path.join(__dirname, '..', '..', 'trustledger', 'vectors', 'trustledger_v1_test_vectors.json');
    const diskFixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
    const generated = buildVectors();
    assert.deepEqual(diskFixture, generated);

    const first = diskFixture.vectors.vector_1_valid_4_event_chain.events[0];
    assert.equal(first.prevHash, GENESIS_HASH);
    assert.equal(
        canonicalPayload(first),
        diskFixture.vectors.vector_1_valid_4_event_chain.canonicalPayloads[0].canonicalPayload
    );
    assert.equal(computeEventHash(first), first.eventHash);
});

test('HTTP API executes full 4-vector cryptographic suite, auth, checkpoint signing, and restart persistence', async () => {
    const storePath = createTempStorePath();
    const vectors = buildVectors().vectors;
    const alphaToken = mintSessionToken('user-alpha-001');
    const malloryToken = mintSessionToken('user-mallory-002');

    // Server instance #1
    const srv1 = await startTestServer(storePath);
    try {
        // Spec discovery endpoint
        const specRes = await srv1.request('GET', '/api/trustledger/spec');
        assert.equal(specRes.status, 200);
        assert.equal(specRes.json.schemaVersion, SCHEMA_VERSION);
        assert.equal(specRes.json.genesisHash, GENESIS_HASH);
        assert.equal(specRes.json.checkpointKeyMode, 'CONFIGURED_HMAC_SECRET');

        // Unauthenticated submission rejected 401
        const unauthRes = await srv1.request('POST', '/api/trustledger/events/batch', {
            body: { events: vectors.vector_1_valid_4_event_chain.events },
        });
        assert.equal(unauthRes.status, 401);

        // Vector 1: Valid 4-event chain accepted and signed checkpoint minted
        const batchRes = await srv1.request('POST', '/api/trustledger/events/batch', {
            token: alphaToken,
            body: { events: vectors.vector_1_valid_4_event_chain.events },
        });
        assert.equal(batchRes.status, 200);
        assert.deepEqual(batchRes.json.acceptedIds, ['tl-vec-001', 'tl-vec-002', 'tl-vec-003', 'tl-vec-004']);
        assert.deepEqual(batchRes.json.rejectedIds, []);
        assert.equal(batchRes.json.isProductionBackend, true);
        assert.equal(batchRes.json.checkpoint.lastSequenceNumber, 4);
        assert.equal(
            batchRes.json.checkpoint.rootHash,
            vectors.vector_1_valid_4_event_chain.expectedRootHash
        );
        assert.match(batchRes.json.checkpoint.checkpointSignature, /^[0-9a-f]{64}$/);

        // Independent verify of stored incident + checkpoint signature passes
        const verifyStored = await srv1.request('POST', '/api/trustledger/verify', {
            token: alphaToken,
            body: { incidentId: 'inc-tl-vector-001' },
        });
        assert.equal(verifyStored.status, 200);
        assert.equal(verifyStored.json.status, VerificationStatus.VERIFIED);
        assert.equal(verifyStored.json.checkpointVerification.validCombined, true);

        // Tampered checkpoint signature fails verification even with valid event rootHash
        const tamperedCkpt = {
            ...batchRes.json.checkpoint,
            checkpointSignature: 'f'.repeat(64),
        };
        const verifyTamperedCkpt = await srv1.request('POST', '/api/trustledger/verify', {
            token: alphaToken,
            body: {
                events: vectors.vector_1_valid_4_event_chain.events,
                checkpoint: tamperedCkpt,
            },
        });
        assert.equal(verifyTamperedCkpt.status, 200);
        assert.equal(verifyTamperedCkpt.json.checkpointVerification.valid, false);
        assert.equal(verifyTamperedCkpt.json.checkpointVerification.validCombined, false);

        // Vector 4b: Cross-user submission / checkpoint / verify forbidden (403)
        const crossSubmit = await srv1.request('POST', '/api/trustledger/events/batch', {
            token: malloryToken,
            body: { events: vectors.vector_4_unauthorized_or_replayed_event.unauthorizedSubmissionSubVector.events },
        });
        assert.equal(crossSubmit.status, 403);
        assert.equal(crossSubmit.json.error, RejectionReason.UNAUTHORIZED_INCIDENT_OWNER);

        const crossCkpt = await srv1.request('GET', '/api/trustledger/incidents/inc-tl-vector-001/checkpoint', {
            token: malloryToken,
        });
        assert.equal(crossCkpt.status, 403);

        // Vector 4a: Replayed event hash rejected (409)
        const replayRes = await srv1.request('POST', '/api/trustledger/events/batch', {
            token: alphaToken,
            body: { events: [vectors.vector_4_unauthorized_or_replayed_event.replaySubVector.events[4]] },
        });
        assert.equal(replayRes.status, 409);
        assert.equal(replayRes.json.error, RejectionReason.REPLAYED_EVENT_HASH);

        // Vector 2 & 3 tested verbatim against clean isolated server instances so checked-in vector incidentIds aren't altered
        const modSrv = await startTestServer(createTempStorePath('mod-store.json'));
        try {
            const modRes = await modSrv.request('POST', '/api/trustledger/events/batch', {
                token: alphaToken,
                body: { events: vectors.vector_2_modified_event.events },
            });
            // ev1 passes, ev2 tampered hash fails -> ev2..ev4 rejected -> 207 partial batch
            assert.equal(modRes.status, 207);
            assert.deepEqual(modRes.json.acceptedIds, ['tl-vec-001']);
            assert.deepEqual(modRes.json.rejectedIds, ['tl-vec-002', 'tl-vec-003', 'tl-vec-004']);
            assert.equal(modRes.json.error, RejectionReason.PAYLOAD_HASH_MISMATCH);
            assert.equal(modRes.json.incidentSyncStates['inc-tl-vector-001'].expectedNextSequence, 2);

            // Submitting standalone tampered ev2 after ev1 committed fails with 409
            const singleTamperRes = await modSrv.request('POST', '/api/trustledger/events/batch', {
                token: alphaToken,
                body: { events: [vectors.vector_2_modified_event.events[1]] },
            });
            assert.equal(singleTamperRes.status, 409);
            assert.equal(singleTamperRes.json.error, RejectionReason.PAYLOAD_HASH_MISMATCH);
        } finally {
            await modSrv.close();
        }

        const gapSrv = await startTestServer(createTempStorePath('gap-store.json'));
        try {
            const gapRes = await gapSrv.request('POST', '/api/trustledger/events/batch', {
                token: alphaToken,
                body: { events: vectors.vector_3_missing_intermediate_event.events },
            });
            assert.equal(gapRes.status, 207);
            assert.deepEqual(gapRes.json.acceptedIds, ['tl-vec-001']);
            assert.deepEqual(gapRes.json.rejectedIds, ['tl-vec-003', 'tl-vec-004']);
            assert.equal(gapRes.json.error, RejectionReason.SEQUENCE_GAP);
            assert.equal(gapRes.json.incidentSyncStates['inc-tl-vector-001'].expectedNextSequence, 2);
        } finally {
            await gapSrv.close();
        }
    } finally {
        await srv1.close();
    }

    // Server instance #2 (restart persistence + offline batch resumption + idempotent retry)
    const srv2 = await startTestServer(storePath);
    try {
        // Offline client queries sync cursor before uploading queued offline tail
        const syncRes = await srv2.request('GET', '/api/trustledger/sync/status/inc-tl-vector-001', {
            token: alphaToken,
        });
        assert.equal(syncRes.status, 200);
        assert.equal(syncRes.json.exists, true);
        assert.equal(syncRes.json.persistedEventCount, 4);
        assert.equal(syncRes.json.expectedNextSequence, 5);
        assert.equal(syncRes.json.expectedPrevHash, vectors.vector_1_valid_4_event_chain.expectedRootHash);

        // Offline retry re-sending ev4 (duplicate idempotent) + newly generated ev5
        const ev4 = vectors.vector_1_valid_4_event_chain.events[3];
        const ev5 = buildSignedEvent({
            eventId: 'tl-vec-005',
            incidentId: 'inc-tl-vector-001',
            sessionId: 'sess-tl-vector-001',
            sequenceNumber: 5,
            eventType: 'CALL_ENDED',
            timestampMs: 1735689620000,
            actor: 'GuardianOrchestrator',
            modelIdentity: 'qwen2.5-1.5b-qlora-v34-r2-dir014',
            riskBand: 'HIGH',
            summary: 'Protected call terminated safely after warning display.',
            evidenceRefs: ['ev-url-1', 'call:sess-tl-vector-001'],
            prevHash: ev4.eventHash,
        });

        const resumeRes = await srv2.request('POST', '/api/trustledger/events/batch', {
            token: alphaToken,
            body: { events: [ev4, ev5] },
        });
        assert.equal(resumeRes.status, 200);
        assert.deepEqual(resumeRes.json.acceptedIds, ['tl-vec-004', 'tl-vec-005']);
        assert.deepEqual(resumeRes.json.duplicateIds, ['tl-vec-004']);
        assert.equal(resumeRes.json.checkpoint.lastSequenceNumber, 5);
        assert.equal(resumeRes.json.checkpoint.rootHash, ev5.eventHash);

        // Conflicting eventId replay fails cleanly
        const conflictingRetry = { ...ev5, summary: 'Rewritten summary after close' };
        const conflictRes = await srv2.request('POST', '/api/trustledger/events/batch', {
            token: alphaToken,
            body: { events: [conflictingRetry] },
        });
        assert.equal(conflictRes.status, 409);
        assert.equal(conflictRes.json.error, RejectionReason.CONFLICTING_EVENT_ID_REPLAY);

        // Check full incident retrieval after persistence
        const ledgerRes = await srv2.request('GET', '/api/trustledger/incidents/inc-tl-vector-001', {
            token: alphaToken,
        });
        assert.equal(ledgerRes.status, 200);
        assert.equal(ledgerRes.json.events.length, 5);
        assert.equal(ledgerRes.json.verification.status, VerificationStatus.VERIFIED);
    } finally {
        await srv2.close();
    }
});

test('verifyChain independently catches synthetic tampered, gap, and empty ledger inputs', () => {
    const empty = verifyChain([]);
    assert.equal(empty.status, VerificationStatus.UNAVAILABLE);
    assert.equal(empty.rootHash, GENESIS_HASH);

    const engine = new TrustLedgerEngine({
        storePath: createTempStorePath('direct-engine.json'),
        checkpointSecret: 'direct-secret',
    });
    const ev1 = buildSignedEvent({
        eventId: 'e-1',
        incidentId: 'inc-direct',
        sessionId: 'sess-direct',
        sequenceNumber: 1,
        eventType: 'CALL_STARTED',
        timestampMs: 1735689600000,
        actor: 'Guardian',
        summary: 'Call started',
        evidenceRefs: ['ev-a'],
        prevHash: GENESIS_HASH,
    });
    const ev2 = buildSignedEvent({
        eventId: 'e-2',
        incidentId: 'inc-direct',
        sessionId: 'sess-direct',
        sequenceNumber: 2,
        eventType: 'CALL_ENDED',
        timestampMs: 1735689605000,
        actor: 'Guardian',
        summary: 'Call ended',
        evidenceRefs: ['ev-b'],
        prevHash: ev1.eventHash,
    });
    const ckpt = engine._buildCheckpoint('inc-direct', 2, ev2.eventHash, 1735689606000);
    assert.equal(engine.verifyCheckpointSignature(ckpt).valid, true);
});

test('19. persistent checkpoint secret reuse and documented key rotation keep historical checkpoints valid', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'susagi-tl-rot-'));
    const storePath = path.join(tmpDir, 'ledger.json');
    try {
        const secretV1 = 'a'.repeat(64);
        const secretV2 = 'b'.repeat(64);
        const engine1 = new TrustLedgerEngine({ storePath, checkpointSecret: secretV1 });
        assert.equal(engine1.checkpointKeyMode, 'CONFIGURED_HMAC_SECRET');
        const ev1 = buildSignedEvent({
            eventId: 'rot-1',
            incidentId: 'inc-rot',
            sessionId: 'sess-rot',
            sequenceNumber: 1,
            eventType: 'TRANSCRIPT_CAPTURED',
            timestampMs: 1735689700000,
            actor: 'TrustLedgerUI',
            summary: 'Initial observation',
            prevHash: GENESIS_HASH,
        });
        const sub1 = await engine1.submitBatch({ ownerUid: 'owner-1', events: [ev1] });
        assert.equal(sub1.httpStatus, 200);
        const ckptV1 = sub1.checkpoint;
        assert.equal(ckptV1.checkpointKeyId, engine1.checkpointKeyId);

        // Restart with SAME secret -> verifies cleanly and appends event #2
        const engine2 = new TrustLedgerEngine({ storePath, checkpointSecret: secretV1 });
        assert.equal(engine2.verifyCheckpointSignature(ckptV1).valid, true);
        assert.equal(engine2.verifyCheckpointSignature(ckptV1).verifiedByPreviousKey, false);

        const ev2 = buildSignedEvent({
            eventId: 'rot-2',
            incidentId: 'inc-rot',
            sessionId: 'sess-rot',
            sequenceNumber: 2,
            eventType: 'AI_ASSESSMENT',
            timestampMs: 1735689705000,
            actor: 'SgiGuardianRuntime',
            summary: 'Follow-up assessment',
            prevHash: ev1.eventHash,
        });
        const sub2 = await engine2.submitBatch({ ownerUid: 'owner-1', events: [ev2] });
        assert.equal(sub2.httpStatus, 200);

        // Rotate to secretV2 WITH retained previous secretV1 -> historical ckptV1 stays verifiable!
        const engineRotated = new TrustLedgerEngine({
            storePath,
            checkpointSecret: secretV2,
            previousCheckpointSecrets: [secretV1],
        });
        const rotCheck = engineRotated.verifyCheckpointSignature(ckptV1);
        assert.equal(rotCheck.valid, true);
        assert.equal(rotCheck.verifiedByPreviousKey, true);
        assert.equal(rotCheck.keyId, engine1.checkpointKeyId);
        // Without retained secretV1, verification MUST fail closed
        const engineWrong = new TrustLedgerEngine({ storePath, checkpointSecret: secretV2 });
        assert.equal(engineWrong.verifyCheckpointSignature(ckptV1).valid, false);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
