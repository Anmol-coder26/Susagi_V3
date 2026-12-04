const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const express = require('express');

const {
    ConsentStatus,
    CallStatus,
    TwilioVoiceCallTransport,
    ProtectiveCallStore,
    ProtectiveCallService,
    computeTwilioSignature,
    createProtectiveCallsRouter,
    buildAutomatedSafetyTwiml,
} = require('../routes/protective_calls');

function tempStorePath() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'susagi-call-test-'));
    return path.join(dir, 'calls.json');
}

class FakeVoiceTransport {
    constructor({ failNext = false } = {}) {
        this.mode = 'fake-voice';
        this.failNext = failNext;
        this.callsPlaced = [];
        this.callsCancelled = [];
    }

    isConfigured() {
        return true;
    }

    async placeCall(payload) {
        this.callsPlaced.push(payload);
        if (this.failNext) {
            this.failNext = false;
            return {
                status: CallStatus.FAILED,
                provider: this.mode,
                configured: true,
                error: 'Simulated upstream error',
            };
        }
        return {
            status: CallStatus.PROVIDER_ACCEPTED,
            provider: this.mode,
            configured: true,
            providerCallSid: `CA_FAKE_${this.callsPlaced.length}`,
            providerStatus: 'queued',
        };
    }

    async cancelCall(sid) {
        this.callsCancelled.push(sid);
        return { cancelled: true };
    }
}

test('blocks outbound calls when opt-in missing, consent unverified, expired, or emergency number', async () => {
    const store = new ProtectiveCallStore(tempStorePath());
    const transport = new FakeVoiceTransport();
    const service = new ProtectiveCallService({ store, transport });

    const noOptIn = await service.initiateProtectiveCall({
        idempotencyKey: 'k1',
        incidentId: 'inc-1',
        to: '+919876543210',
        riskBand: 'HIGH',
        protectiveCallingOptIn: false,
        consentStatus: ConsentStatus.VERIFIED,
    });
    assert.equal(noOptIn.status, CallStatus.BLOCKED_POLICY);

    const noConsent = await service.initiateProtectiveCall({
        idempotencyKey: 'k2',
        incidentId: 'inc-2',
        to: '+919876543210',
        riskBand: 'HIGH',
        protectiveCallingOptIn: true,
        consentStatus: ConsentStatus.UNVERIFIED,
    });
    assert.equal(noConsent.status, CallStatus.BLOCKED_POLICY);

    const emergency = await service.initiateProtectiveCall({
        idempotencyKey: 'k3',
        incidentId: 'inc-3',
        to: '+911930',
        riskBand: 'CRITICAL',
        protectiveCallingOptIn: true,
        consentStatus: ConsentStatus.VERIFIED,
    });
    assert.equal(emergency.status, CallStatus.BLOCKED_POLICY);
    assert.equal(emergency.requiresUserDialer, true);

    const expired = await service.initiateProtectiveCall({
        idempotencyKey: 'k4',
        incidentId: 'inc-4',
        to: '+919876543210',
        riskBand: 'HIGH',
        protectiveCallingOptIn: true,
        consentStatus: ConsentStatus.VERIFIED,
        expiresAt: 1000,
        nowMs: 2000,
    });
    assert.equal(expired.status, CallStatus.BLOCKED_POLICY);
    assert.equal(transport.callsPlaced.length, 0);
});

test('returns NOT_CONFIGURED honestly when Twilio voice credentials are absent', async () => {
    const store = new ProtectiveCallStore(tempStorePath());
    const transport = new TwilioVoiceCallTransport({ accountSid: '', authToken: '', fromNumber: '' });
    const service = new ProtectiveCallService({ store, transport });

    await store.setRecipientConsent('+919876543210', ConsentStatus.VERIFIED, 'sms-reply');
    const result = await service.initiateProtectiveCall({
        idempotencyKey: 'k-unconf',
        incidentId: 'inc-unconf',
        to: '+919876543210',
        riskBand: 'HIGH',
        protectiveCallingOptIn: true,
    });

    assert.equal(result.httpStatus, 503);
    assert.equal(result.status, CallStatus.NOT_CONFIGURED);
    assert.equal(result.configured, false);
    assert.equal(result.requiresUserDialer, true);
});

test('enforces idempotency, cooldown, daily cap, persistence, cancellation, and revocation', async () => {
    const storePath = tempStorePath();
    const store = new ProtectiveCallStore(storePath);
    const transport = new FakeVoiceTransport();
    const service = new ProtectiveCallService({
        store,
        transport,
        cooldownMs: 1000,
        maxCallsPerDay: 2,
    });

    await store.setRecipientConsent('9876543210', ConsentStatus.VERIFIED, 'opt-in-otp');

    // Concurrent duplicate requests share single dispatch
    const [r1, r2] = await Promise.all([
        service.initiateProtectiveCall({
            idempotencyKey: 'k-dup',
            incidentId: 'inc-1',
            to: '9876543210',
            riskBand: 'HIGH',
            protectiveCallingOptIn: true,
            nowMs: 10_000,
        }),
        service.initiateProtectiveCall({
            idempotencyKey: 'k-dup',
            incidentId: 'inc-1',
            to: '9876543210',
            riskBand: 'HIGH',
            protectiveCallingOptIn: true,
            nowMs: 10_000,
        }),
    ]);
    assert.equal(r1.status, CallStatus.PROVIDER_ACCEPTED);
    assert.equal(r2.status, CallStatus.PROVIDER_ACCEPTED);
    assert.equal(transport.callsPlaced.length, 1);

    // Cooldown block within 1000ms
    const cooldownBlocked = await service.initiateProtectiveCall({
        idempotencyKey: 'k-cool',
        incidentId: 'inc-2',
        to: '9876543210',
        riskBand: 'HIGH',
        protectiveCallingOptIn: true,
        nowMs: 10_500,
    });
    assert.equal(cooldownBlocked.status, CallStatus.BLOCKED_POLICY);

    // Second allowed call after cooldown
    const secondOk = await service.initiateProtectiveCall({
        idempotencyKey: 'k-second',
        incidentId: 'inc-3',
        to: '9876543210',
        riskBand: 'CRITICAL',
        protectiveCallingOptIn: true,
        nowMs: 12_000,
    });
    assert.equal(secondOk.status, CallStatus.PROVIDER_ACCEPTED);

    // Reload persisted store from disk and verify daily limit of 2 persists across restart
    const reloadedStore = new ProtectiveCallStore(storePath);
    const reloadedService = new ProtectiveCallService({
        store: reloadedStore,
        transport,
        cooldownMs: 1000,
        maxCallsPerDay: 2,
    });
    const capBlocked = await reloadedService.initiateProtectiveCall({
        idempotencyKey: 'k-cap',
        incidentId: 'inc-4',
        to: '9876543210',
        riskBand: 'HIGH',
        protectiveCallingOptIn: true,
        nowMs: 20_000,
    });
    assert.equal(capBlocked.status, CallStatus.BLOCKED_POLICY);
    assert.match(capBlocked.reason, /Daily limit/i);

    // Explicit pre-dial cancellation blocks execution
    await reloadedService.cancelProtectiveCall('k-cancel-early', 'User tapped Cancel');
    const cancelled = await reloadedService.initiateProtectiveCall({
        idempotencyKey: 'k-cancel-early',
        incidentId: 'inc-5',
        to: '+919999888877',
        riskBand: 'HIGH',
        protectiveCallingOptIn: true,
        consentStatus: ConsentStatus.VERIFIED,
        nowMs: 25_000,
    });
    assert.equal(cancelled.status, CallStatus.CANCELLED);

    // Consent revocation blocks immediately even before external dial
    const anotherTransport = new FakeVoiceTransport();
    const revService = new ProtectiveCallService({
        store: new ProtectiveCallStore(tempStorePath()),
        transport: anotherTransport,
        cooldownMs: 0,
        maxCallsPerDay: 5,
    });
    await revService.store.setRecipientConsent('+919111222333', ConsentStatus.VERIFIED);
    const revResult = await revService.initiateProtectiveCall(
        {
            idempotencyKey: 'k-rev',
            incidentId: 'inc-rev',
            to: '+919111222333',
            riskBand: 'HIGH',
            protectiveCallingOptIn: true,
        },
        {
            beforeTransportHook: async () => {
                await revService.store.setRecipientConsent('+919111222333', ConsentStatus.REVOKED);
            },
        }
    );
    assert.equal(revResult.status, CallStatus.BLOCKED_POLICY);
    assert.equal(anotherTransport.callsPlaced.length, 0);
});

test('redacts secrets in TwiML, validates Twilio webhook HMAC-SHA1, and updates status', async () => {
    const twiml = buildAutomatedSafetyTwiml({
        incidentId: 'inc_42',
        protectedUserLabel: 'Asha',
        riskBand: 'CRITICAL',
        threatSummary: 'Caller asked OTP 482910 and UPI rahul@okicici phone 9876543210',
    });
    assert.match(twiml, /automated safety notification from SuSagi Guardian/i);
    assert.doesNotMatch(twiml, /482910/);
    assert.doesNotMatch(twiml, /rahul@okicici/);
    assert.doesNotMatch(twiml, /9876543210/);
    assert.match(twiml, /REDACTED_SECRET/);
    assert.match(twiml, /REDACTED_HANDLE/);
    assert.match(twiml, /REDACTED_PHONE/);

    const store = new ProtectiveCallStore(tempStorePath());
    const transport = new FakeVoiceTransport();
    const service = new ProtectiveCallService({ store, transport });
    await store.setRecipientConsent('+919811112222', ConsentStatus.VERIFIED);

    const authToken = 'test_twilio_auth_secret';
    const app = express();
    app.use(express.json());
    const { router } = createProtectiveCallsRouter({ service, webhookAuthToken: authToken });
    app.use(router);

    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        const callRes = await fetch(`${baseUrl}/alerts/trusted-contact/call`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                idempotencyKey: 'k-web',
                incidentId: 'inc-web',
                to: '+919811112222',
                riskBand: 'CRITICAL',
                protectiveCallingOptIn: true,
            }),
        });
        assert.equal(callRes.status, 202);
        const placed = await callRes.json();
        assert.equal(placed.providerCallSid, 'CA_FAKE_1');

        const webhookUrl = `${baseUrl}/alerts/trusted-contact/call/webhook/twilio`;
        const formObj = { CallSid: 'CA_FAKE_1', CallStatus: 'completed' };

        // Reject forged signature
        const forgedRes = await fetch(webhookUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                'X-Twilio-Signature': 'AAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            },
            body: new URLSearchParams(formObj).toString(),
        });
        assert.equal(forgedRes.status, 403);

        // Accept valid signature
        const validSig = computeTwilioSignature(authToken, webhookUrl, formObj);
        const okRes = await fetch(webhookUrl, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                'X-Twilio-Signature': validSig,
            },
            body: new URLSearchParams(formObj).toString(),
        });
        assert.equal(okRes.status, 200);
        const okJson = await okRes.json();
        assert.equal(okJson.status, CallStatus.COMPLETED);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});
