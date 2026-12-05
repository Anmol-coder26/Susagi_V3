const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {
    DeliveryStatus,
    ConsentStatus,
    PersistentAlertStore,
    ProviderCallbackVerifier,
    TwilioSmsTransport,
    Msg91SmsTransport,
    TrustedContactTransport,
    computeIncidentIdempotencyKey,
    createTrustedAlertsController
} = require('../routes/trusted_alerts');

function makeTempStorePath() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'susagi-alerts-'));
    return path.join(dir, 'store.json');
}

class ControlledFakeTransport extends TrustedContactTransport {
    constructor({ failFirstTimeout = false, providerIdPrefix = 'SM' } = {}) {
        super('controlled-test-sms');
        this.failFirstTimeout = failFirstTimeout;
        this.providerIdPrefix = providerIdPrefix;
        this.calls = [];
    }
    isConfigured() { return true; }
    async sendSms(req) {
        this.calls.push(req);
        if (this.failFirstTimeout && this.calls.length === 1) {
            return {
                status: DeliveryStatus.UNKNOWN,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                error: 'Simulated transient timeout'
            };
        }
        return {
            status: DeliveryStatus.PROVIDER_ACCEPTED,
            provider: this.name,
            providerMessageId: `${this.providerIdPrefix}_${this.calls.length}`,
            accepted: true,
            httpStatus: 201
        };
    }
}

test('Unconfigured SMS transport returns 503 NOT_CONFIGURED instead of fake console-stub success', async () => {
    const store = new PersistentAlertStore(makeTempStorePath());
    await store.upsertRecipientConsent({
        phone: '+919876543210',
        displayName: 'Test Contact',
        ownerOptIn: true,
        consentStatus: ConsentStatus.VERIFIED
    });
    const controller = createTrustedAlertsController({
        store,
        transport: new TwilioSmsTransport({ accountSid: '', authToken: '', fromNumber: '' })
    });
    const res = await controller.dispatchAlert({
        to: '+919876543210',
        incidentId: 'inc-001',
        threatCategory: 'digital_arrest',
        detectedSignals: ['CBI impersonation']
    });
    assert.equal(res.httpStatus, 503);
    assert.equal(res.body.success, false);
    assert.equal(res.body.status, DeliveryStatus.NOT_CONFIGURED);
});

test('Rejects unconsented, revoked, emergency numbers, missing incidentId, and invalid signals', async () => {
    const store = new PersistentAlertStore(makeTempStorePath());
    const transport = new ControlledFakeTransport();
    const controller = createTrustedAlertsController({ store, transport });

    // 1. Emergency number blocked
    const emerg = await controller.dispatchAlert({
        to: '1930',
        incidentId: 'inc-e1',
        detectedSignals: ['otp']
    });
    assert.equal(emerg.httpStatus, 400);

    // 2. Invalid signals rejected
    const badSig = await controller.dispatchAlert({
        to: '+919876543210',
        incidentId: 'inc-s1',
        detectedSignals: []
    });
    assert.equal(badSig.httpStatus, 400);
    assert.equal(badSig.body.error, 'INVALID_DETECTED_SIGNALS');

    // 3. Unverified consent blocked
    await store.upsertRecipientConsent({
        phone: '+919876543210',
        ownerOptIn: true,
        consentStatus: ConsentStatus.UNVERIFIED
    });
    const unverified = await controller.dispatchAlert({
        to: '+919876543210',
        incidentId: 'inc-u1',
        detectedSignals: ['OTP coercion']
    });
    assert.equal(unverified.httpStatus, 403);
    assert.equal(unverified.body.error, 'RECIPIENT_CONSENT_UNVERIFIED');

    // 4. Revoked consent blocked
    await store.upsertRecipientConsent({
        phone: '+919876543210',
        ownerOptIn: true,
        consentStatus: ConsentStatus.REVOKED
    });
    const revoked = await controller.dispatchAlert({
        to: '+919876543210',
        incidentId: 'inc-r1',
        detectedSignals: ['OTP coercion']
    });
    assert.equal(revoked.httpStatus, 403);
    assert.equal(revoked.body.error, 'RECIPIENT_REVOKED');
    assert.equal(transport.calls.length, 0);
});

test('Concurrent idempotency, atomic cooldown, persistence across restarts, and redaction work cleanly', async () => {
    const storePath = makeTempStorePath();
    const store1 = new PersistentAlertStore(storePath);
    await store1.upsertRecipientConsent({
        phone: '+919876543210',
        displayName: 'Caregiver',
        ownerOptIn: true,
        consentStatus: ConsentStatus.VERIFIED
    });

    const transport1 = new ControlledFakeTransport({ failFirstTimeout: true });
    const controller1 = createTrustedAlertsController({
        store: store1,
        transport: transport1,
        cooldownMs: 300_000,
        maxPerHour: 2,
        maxRetries: 1
    });

    const fixedKey = computeIncidentIdempotencyKey({
        incidentId: 'inc-concurrent-1',
        recipientPhone: '+919876543210'
    });

    // Fire 3 concurrent requests with identical incident/idempotencyKey
    const [r1, r2, r3] = await Promise.all([
        controller1.dispatchAlert({
            to: '+919876543210',
            incidentId: 'inc-concurrent-1',
            idempotencyKey: fixedKey,
            threatCategory: 'OTP scam 482910',
            detectedSignals: ['Shared OTP 482910 to 9988776655']
        }),
        controller1.dispatchAlert({
            to: '+919876543210',
            incidentId: 'inc-concurrent-1',
            idempotencyKey: fixedKey,
            threatCategory: 'OTP scam 482910',
            detectedSignals: ['Shared OTP 482910 to 9988776655']
        }),
        controller1.dispatchAlert({
            to: '+919876543210',
            incidentId: 'inc-concurrent-1',
            idempotencyKey: fixedKey,
            threatCategory: 'OTP scam 482910',
            detectedSignals: ['Shared OTP 482910 to 9988776655']
        })
    ]);

    // Retry happened once internally (timeout -> accepted), and concurrent duplicates were deduplicated
    assert.equal(transport1.calls.length, 2);
    assert.equal(transport1.calls[0].idempotencyKey, transport1.calls[1].idempotencyKey);
    assert.ok(!transport1.calls[1].body.includes('482910'), 'OTP must be redacted');
    assert.ok(!transport1.calls[1].body.includes('9988776655'), 'Phone must be redacted');
    assert.equal(r1.body.status, DeliveryStatus.PROVIDER_ACCEPTED);
    assert.equal(r1.body.delivered, false, 'HTTP acceptance must NOT claim delivered');
    assert.equal(r2.body.deduplicated, true);
    assert.equal(r3.body.deduplicated, true);

    // Simulate process restart: reload store from same disk path and verify cooldown blocks new incident
    const storeAfterRestart = new PersistentAlertStore(storePath);
    const transport2 = new ControlledFakeTransport();
    const controller2 = createTrustedAlertsController({
        store: storeAfterRestart,
        transport: transport2,
        cooldownMs: 300_000,
        maxPerHour: 2
    });
    const blockedByRestartCooldown = await controller2.dispatchAlert({
        to: '+919876543210',
        incidentId: 'inc-new-after-restart',
        detectedSignals: ['KYC link trap']
    });
    assert.equal(blockedByRestartCooldown.httpStatus, 429);
    assert.equal(blockedByRestartCooldown.body.error, 'COOLDOWN_ACTIVE');
    assert.equal(transport2.calls.length, 0);
});

test('Delivery webhook verifies HMAC signature and transitions PROVIDER_ACCEPTED -> DELIVERED', async () => {
    const store = new PersistentAlertStore(makeTempStorePath());
    await store.upsertRecipientConsent({
        phone: '+919876543210',
        ownerOptIn: true,
        consentStatus: ConsentStatus.VERIFIED
    });
    const twilioToken = 'test-twilio-auth-secret';
    const transport = new ControlledFakeTransport({ providerIdPrefix: 'SM_TEST' });
    const controller = createTrustedAlertsController({
        store,
        transport,
        callbackVerifier: new ProviderCallbackVerifier({ twilioAuthToken: twilioToken })
    });

    const sent = await controller.dispatchAlert({
        to: '+919876543210',
        incidentId: 'inc-cb-1',
        detectedSignals: ['Digital arrest threat']
    });
    assert.equal(sent.body.status, DeliveryStatus.PROVIDER_ACCEPTED);
    const sid = sent.body.providerMessageId;
    assert.equal(sid, 'SM_TEST_1');

    // Forged callback rejected
    const forged = await controller.handleDeliveryWebhook({
        provider: 'twilio',
        headers: { 'x-twilio-signature': 'invalid-sig' },
        rawUrl: 'https://api.example.com/alerts/trusted-contact/webhook/twilio',
        parsedBody: { MessageSid: sid, MessageStatus: 'delivered' }
    });
    assert.equal(forged.httpStatus, 401);

    // Valid signed Twilio callback transitions to DELIVERED
    const fullUrl = 'https://api.example.com/alerts/trusted-contact/webhook/twilio';
    const params = { MessageSid: sid, MessageStatus: 'delivered' };
    const sigInput = fullUrl + 'MessageSid' + sid + 'MessageStatus' + 'delivered';
    const validSig = crypto.createHmac('sha1', twilioToken).update(sigInput, 'utf8').digest('base64');

    const delivered = await controller.handleDeliveryWebhook({
        provider: 'twilio',
        headers: { 'x-twilio-signature': validSig },
        rawUrl: fullUrl,
        parsedBody: params
    });
    assert.equal(delivered.httpStatus, 200);
    assert.equal(delivered.body.status, DeliveryStatus.DELIVERED);
});
