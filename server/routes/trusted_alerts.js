const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DeliveryStatus = Object.freeze({
    NOT_CONFIGURED: 'NOT_CONFIGURED',
    PREPARED: 'PREPARED',
    QUEUED: 'QUEUED',
    PROVIDER_ACCEPTED: 'PROVIDER_ACCEPTED',
    SENT: 'SENT',
    DELIVERED: 'DELIVERED',
    FAILED: 'FAILED',
    UNKNOWN: 'UNKNOWN'
});

const ConsentStatus = Object.freeze({
    UNVERIFIED: 'UNVERIFIED',
    VERIFIED: 'VERIFIED',
    REVOKED: 'REVOKED'
});

const EMERGENCY_NUMBERS = new Set(['100', '101', '102', '108', '112', '181', '1098', '1930', '911', '999']);
const E164_PHONE_REGEX = /^\+[1-9]\d{7,14}$/;
const DEFAULT_DATA_DIR = path.join(__dirname, '..', '.data');

function normalizeE164Phone(raw) {
    if (typeof raw !== 'string') return null;
    const cleaned = raw.replace(/[\s()-]/g, '').trim();
    if (!cleaned) return null;
    const digits = cleaned.replace(/\D/g, '');
    if (EMERGENCY_NUMBERS.has(digits)) return null;
    if (E164_PHONE_REGEX.test(cleaned)) return cleaned;
    // Convenience normalization ONLY for explicit 10-digit Indian mobile numbers
    if (/^[6-9]\d{9}$/.test(cleaned)) return `+91${cleaned}`;
    return null;
}

function hashPhone(phone) {
    return crypto.createHash('sha256').update(String(phone)).digest('hex').slice(0, 16);
}

function redactSensitiveText(rawText) {
    if (typeof rawText !== 'string') return '';
    return rawText
        .replace(/\b\d{4,8}\b/g, '[CODE_REDACTED]')
        .replace(/(?:\+?91[- ]?)?[6-9]\d{9}/g, '[PHONE_REDACTED]')
        .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\b/g, '[ID_REDACTED]')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 160);
}

function validateAndSanitizeSignals(signals) {
    if (!Array.isArray(signals) || signals.length === 0) {
        return { valid: false, error: 'detectedSignals must be a non-empty array of strings.' };
    }
    const sanitized = [];
    for (const item of signals.slice(0, 5)) {
        if (typeof item !== 'string') {
            return { valid: false, error: 'Each detectedSignal must be a string.' };
        }
        const cleaned = redactSensitiveText(item).slice(0, 48);
        if (cleaned.length > 0) sanitized.push(cleaned);
    }
    if (sanitized.length === 0) {
        return { valid: false, error: 'detectedSignals must contain at least one non-empty signal.' };
    }
    return { valid: true, signals: sanitized };
}

function buildDltMinimalSmsBody({ threatCategory, incidentId, detectedSignals }) {
    const safeCategory = redactSensitiveText(threatCategory || 'High-risk scam').slice(0, 32) || 'High-risk scam';
    const safeSignals = (detectedSignals || []).slice(0, 2).join(', ').slice(0, 48);
    const shortIncident = String(incidentId || 'INC').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 16) || 'INC';
    // Minimal DLT-compatible template: zero OTPs, zero call transcripts, clear SuSagi identity
    return `SuSagi Guardian Alert: Suspicious call (${safeCategory}; ${safeSignals}) detected for your consenting contact. Ref:${shortIncident}. Check on them safely.`;
}

function computeIncidentIdempotencyKey({ incidentId, recipientPhone, authorizedAction = 'SEND_TRUSTED_SMS' }) {
    const payload = `${String(incidentId).trim()}|${hashPhone(recipientPhone)}|${String(authorizedAction).trim()}`;
    return 'sg-alert-' + crypto.createHash('sha256').update(payload).digest('hex').slice(0, 24);
}

/**
 * Atomic file-backed store with in-process mutex serialization for idempotency,
 * recipient consent/revocation, and persistent rate-limiting across restarts.
 */
class PersistentAlertStore {
    constructor(filePath = path.join(DEFAULT_DATA_DIR, 'trusted_alerts_store.json')) {
        this.filePath = filePath;
        this._queue = Promise.resolve();
        this.state = this._loadFromDisk();
    }

    _loadFromDisk() {
        try {
            if (fs.existsSync(this.filePath)) {
                const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
                return {
                    recipients: parsed.recipients || {},
                    alertsByKey: parsed.alertsByKey || {},
                    alertsByProviderId: parsed.alertsByProviderId || {},
                    recipientTimestamps: parsed.recipientTimestamps || {}
                };
            }
        } catch (_err) {}
        return {
            recipients: {},
            alertsByKey: {},
            alertsByProviderId: {},
            recipientTimestamps: {}
        };
    }

    _persistAtomic() {
        const dir = path.dirname(this.filePath);
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
        }
        const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), 'utf8');
        fs.renameSync(tmpPath, this.filePath);
    }

    runExclusive(fn) {
        const run = this._queue.then(() => fn(this.state));
        this._queue = run.catch(() => {});
        return run;
    }

    async upsertRecipientConsent({ phone, displayName, ownerOptIn, consentStatus }) {
        const normalized = normalizeE164Phone(phone);
        if (!normalized) {
            throw new Error('INVALID_RECIPIENT_PHONE');
        }
        if (!Object.values(ConsentStatus).includes(consentStatus)) {
            throw new Error('INVALID_CONSENT_STATUS');
        }
        const key = hashPhone(normalized);
        return this.runExclusive((state) => {
            const now = Date.now();
            const existing = state.recipients[key] || {};
            const record = {
                recipientHash: key,
                maskedPhone: `${normalized.slice(0, 4)}****${normalized.slice(-2)}`,
                displayName: String(displayName || existing.displayName || 'Trusted Contact').slice(0, 60),
                ownerOptIn: Boolean(ownerOptIn),
                consentStatus,
                consentUpdatedAt: now,
                revokedAt: consentStatus === ConsentStatus.REVOKED ? now : existing.revokedAt || null
            };
            state.recipients[key] = record;
            this._persistAtomic();
            return record;
        });
    }

    async getRecipientConsent(phone) {
        const normalized = normalizeE164Phone(phone);
        if (!normalized) return null;
        const key = hashPhone(normalized);
        return this.runExclusive((state) => state.recipients[key] || null);
    }

    async getAlertByKey(idempotencyKey) {
        return this.runExclusive((state) => state.alertsByKey[idempotencyKey] || null);
    }
}

class ProviderCallbackVerifier {
    constructor({ twilioAuthToken = '', msg91WebhookSecret = '', sandboxWebhookSecret = '' } = {}) {
        this.twilioAuthToken = twilioAuthToken;
        this.msg91WebhookSecret = msg91WebhookSecret;
        this.sandboxWebhookSecret = sandboxWebhookSecret;
    }

    verifySandboxSignature({ signatureHeader, rawBodyString }) {
        if (!this.sandboxWebhookSecret || !signatureHeader) return false;
        const expected = crypto
            .createHmac('sha256', this.sandboxWebhookSecret)
            .update(String(rawBodyString || ''), 'utf8')
            .digest('hex');
        const sigBuf = Buffer.from(String(signatureHeader).toLowerCase(), 'utf8');
        const expBuf = Buffer.from(expected.toLowerCase(), 'utf8');
        if (sigBuf.length !== expBuf.length) return false;
        return crypto.timingSafeEqual(sigBuf, expBuf);
    }

    verifyTwilioSignature({ signatureHeader, fullUrl, params = {} }) {
        if (!this.twilioAuthToken || !signatureHeader || !fullUrl) return false;
        const sortedKeys = Object.keys(params).sort();
        let data = fullUrl;
        for (const k of sortedKeys) {
            data += k + String(params[k]);
        }
        const expected = crypto
            .createHmac('sha1', this.twilioAuthToken)
            .update(data, 'utf8')
            .digest('base64');
        const sigBuf = Buffer.from(String(signatureHeader), 'utf8');
        const expBuf = Buffer.from(expected, 'utf8');
        if (sigBuf.length !== expBuf.length) return false;
        return crypto.timingSafeEqual(sigBuf, expBuf);
    }

    verifyMsg91Signature({ signatureHeader, rawBodyString }) {
        if (!this.msg91WebhookSecret || !signatureHeader) return false;
        const expected = crypto
            .createHmac('sha256', this.msg91WebhookSecret)
            .update(String(rawBodyString || ''), 'utf8')
            .digest('hex');
        const sigBuf = Buffer.from(String(signatureHeader).toLowerCase(), 'utf8');
        const expBuf = Buffer.from(expected.toLowerCase(), 'utf8');
        if (sigBuf.length !== expBuf.length) return false;
        return crypto.timingSafeEqual(sigBuf, expBuf);
    }
}

/**
 * Base transport abstraction: TrustedContactTransport
 */
class TrustedContactTransport {
    constructor(name) {
        this.name = name;
    }
    isConfigured() { return false; }
    async sendSms(_smsDispatchRequest) {
        return {
            status: DeliveryStatus.NOT_CONFIGURED,
            provider: this.name,
            providerMessageId: null,
            accepted: false,
            error: 'SMS provider transport not configured.'
        };
    }
}

class Msg91SmsTransport extends TrustedContactTransport {
    constructor({
        authKey = process.env.MSG91_AUTH_KEY || '',
        senderId = process.env.MSG91_SENDER_ID || '',
        templateId = process.env.MSG91_TEMPLATE_ID || '',
        dltEntityId = process.env.MSG91_DLT_ENTITY_ID || '',
        fetchImpl = globalThis.fetch
    } = {}) {
        super('msg91-dlt');
        this.authKey = authKey.trim();
        this.senderId = senderId.trim();
        this.templateId = templateId.trim();
        this.dltEntityId = dltEntityId.trim();
        this.fetchImpl = fetchImpl;
    }

    isConfigured() {
        return Boolean(this.authKey && this.senderId && this.templateId);
    }

    async sendSms(req) {
        if (!this.isConfigured()) {
            return {
                status: DeliveryStatus.NOT_CONFIGURED,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                error: 'MSG91 credentials (MSG91_AUTH_KEY, MSG91_SENDER_ID, MSG91_TEMPLATE_ID) are not configured.'
            };
        }
        const mobileDigits = req.to.replace(/^\+/, '');
        const payload = {
            template_id: this.templateId,
            sender: this.senderId,
            short_url: '0',
            recipients: [
                {
                    mobiles: mobileDigits,
                    var1: req.threatCategory.slice(0, 30),
                    var2: req.incidentId.slice(0, 20)
                }
            ]
        };
        try {
            const resp = await this.fetchImpl('https://control.msg91.com/api/v5/flow/', {
                method: 'POST',
                headers: {
                    authkey: this.authKey,
                    'Content-Type': 'application/json',
                    'X-Idempotency-Key': req.idempotencyKey
                },
                body: JSON.stringify(payload),
                signal: AbortSignal.timeout(8000)
            });
            const data = await resp.json().catch(() => ({}));
            if (resp.ok && (data.type === 'success' || data.request_id)) {
                return {
                    status: DeliveryStatus.PROVIDER_ACCEPTED,
                    provider: this.name,
                    providerMessageId: String(data.request_id || data.message || ''),
                    accepted: true,
                    httpStatus: resp.status
                };
            }
            return {
                status: DeliveryStatus.FAILED,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                httpStatus: resp.status,
                error: data.message || `MSG91 returned HTTP ${resp.status}`
            };
        } catch (err) {
            return {
                status: DeliveryStatus.UNKNOWN,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                error: `MSG91 request error/timeout: ${err.message}`
            };
        }
    }
}

class TwilioSmsTransport extends TrustedContactTransport {
    constructor({
        accountSid = process.env.TWILIO_ACCOUNT_SID || '',
        authToken = process.env.TWILIO_AUTH_TOKEN || '',
        fromNumber = process.env.TWILIO_FROM_NUMBER || '',
        statusCallbackUrl = process.env.TWILIO_STATUS_CALLBACK_URL || '',
        fetchImpl = globalThis.fetch
    } = {}) {
        super('twilio-sms');
        this.accountSid = accountSid.trim();
        this.authToken = authToken.trim();
        this.fromNumber = fromNumber.trim();
        this.statusCallbackUrl = statusCallbackUrl.trim();
        this.fetchImpl = fetchImpl;
    }

    isConfigured() {
        return Boolean(this.accountSid && this.authToken && this.fromNumber);
    }

    async sendSms(req) {
        if (!this.isConfigured()) {
            return {
                status: DeliveryStatus.NOT_CONFIGURED,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                error: 'Twilio credentials (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER) are not configured.'
            };
        }
        const form = new URLSearchParams();
        form.set('To', req.to);
        form.set('From', this.fromNumber);
        form.set('Body', req.body);
        if (this.statusCallbackUrl) {
            form.set('StatusCallback', this.statusCallbackUrl);
        }

        const authB64 = Buffer.from(`${this.accountSid}:${this.authToken}`, 'utf8').toString('base64');
        try {
            const resp = await this.fetchImpl(
                `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(this.accountSid)}/Messages.json`,
                {
                    method: 'POST',
                    headers: {
                        Authorization: `Basic ${authB64}`,
                        'Content-Type': 'application/x-www-form-urlencoded'
                    },
                    body: form.toString(),
                    signal: AbortSignal.timeout(8000)
                }
            );
            const data = await resp.json().catch(() => ({}));
            if (resp.ok && data.sid) {
                // Twilio accepted/queued the message; NOT DELIVERED until status callback confirms delivered
                const mapped = String(data.status || '').toLowerCase() === 'sent'
                    ? DeliveryStatus.SENT
                    : DeliveryStatus.PROVIDER_ACCEPTED;
                return {
                    status: mapped,
                    provider: this.name,
                    providerMessageId: data.sid,
                    accepted: true,
                    httpStatus: resp.status
                };
            }
            return {
                status: DeliveryStatus.FAILED,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                httpStatus: resp.status,
                error: data.message || `Twilio returned HTTP ${resp.status}`
            };
        } catch (err) {
            return {
                status: DeliveryStatus.UNKNOWN,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                error: `Twilio request error/timeout: ${err.message}`
            };
        }
    }
}

class SandboxWebhookSmsTransport extends TrustedContactTransport {
    constructor({
        webhookUrl = process.env.TRUSTED_SANDBOX_WEBHOOK_URL || '',
        webhookSecret = process.env.SANDBOX_WEBHOOK_SECRET || '',
        callbackUrl = process.env.SANDBOX_STATUS_CALLBACK_URL || '',
        fetchImpl = globalThis.fetch
    } = {}) {
        super('sandbox-controlled-recipient');
        this.webhookUrl = webhookUrl.trim();
        this.webhookSecret = webhookSecret.trim();
        this.callbackUrl = callbackUrl.trim();
        this.fetchImpl = fetchImpl;
    }

    isConfigured() {
        return Boolean(this.webhookUrl && this.webhookSecret);
    }

    async sendSms(req) {
        if (!this.isConfigured()) {
            return {
                status: DeliveryStatus.NOT_CONFIGURED,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                error: 'Controlled sandbox recipient webhook URL/secret not configured.'
            };
        }
        try {
            const payload = {
                idempotencyKey: req.idempotencyKey,
                incidentId: req.incidentId,
                to: req.to,
                threatCategory: req.threatCategory,
                detectedSignals: req.detectedSignals,
                body: req.body,
                callbackUrl: this.callbackUrl,
                isSimulatedDelivery: true
            };
            const resp = await this.fetchImpl(this.webhookUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Idempotency-Key': req.idempotencyKey
                },
                body: JSON.stringify(payload),
                signal: AbortSignal.timeout(8000)
            });
            const data = await resp.json().catch(() => ({}));
            if (resp.ok && data.receiptId) {
                return {
                    status: DeliveryStatus.PROVIDER_ACCEPTED,
                    provider: this.name,
                    providerMessageId: String(data.receiptId),
                    accepted: true,
                    httpStatus: resp.status
                };
            }
            return {
                status: DeliveryStatus.FAILED,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                httpStatus: resp.status,
                error: data.error || `Sandbox recipient returned HTTP ${resp.status}`
            };
        } catch (err) {
            return {
                status: DeliveryStatus.UNKNOWN,
                provider: this.name,
                providerMessageId: null,
                accepted: false,
                error: `Sandbox recipient error: ${err.message}`
            };
        }
    }
}

function selectConfiguredTransport(env = process.env, customTransport = null) {
    if (customTransport) return customTransport;
    const preferred = (env.TRUSTED_SMS_PROVIDER || '').trim().toLowerCase();
    const msg91 = new Msg91SmsTransport({
        authKey: env.MSG91_AUTH_KEY || '',
        senderId: env.MSG91_SENDER_ID || '',
        templateId: env.MSG91_TEMPLATE_ID || '',
        dltEntityId: env.MSG91_DLT_ENTITY_ID || ''
    });
    const twilio = new TwilioSmsTransport({
        accountSid: env.TWILIO_ACCOUNT_SID || '',
        authToken: env.TWILIO_AUTH_TOKEN || '',
        fromNumber: env.TWILIO_FROM_NUMBER || '',
        statusCallbackUrl: env.TWILIO_STATUS_CALLBACK_URL || ''
    });
    const sandbox = new SandboxWebhookSmsTransport({
        webhookUrl: env.TRUSTED_SANDBOX_WEBHOOK_URL || '',
        webhookSecret: env.SANDBOX_WEBHOOK_SECRET || '',
        callbackUrl: env.SANDBOX_STATUS_CALLBACK_URL || ''
    });
    if (preferred === 'msg91') return msg91;
    if (preferred === 'twilio') return twilio;
    if (preferred === 'sandbox' && String(env.ALLOW_CONTROLLED_SANDBOX_SMS || '').toLowerCase() === 'true') return sandbox;
    if (msg91.isConfigured()) return msg91;
    if (twilio.isConfigured()) return twilio;
    return new TrustedContactTransport('unconfigured');
}

function createTrustedAlertsController({
    store = new PersistentAlertStore(),
    transport = selectConfiguredTransport(),
    callbackVerifier = new ProviderCallbackVerifier({
        twilioAuthToken: process.env.TWILIO_AUTH_TOKEN || '',
        msg91WebhookSecret: process.env.MSG91_WEBHOOK_SECRET || '',
        sandboxWebhookSecret: process.env.SANDBOX_WEBHOOK_SECRET || ''
    }),
    cooldownMs = 5 * 60 * 1000,
    maxPerHour = 3,
    maxRetries = 1
} = {}) {

    async function dispatchAlert(reqBody) {
        const {
            to,
            incidentId,
            authorizedAction = 'SEND_TRUSTED_SMS',
            idempotencyKey: rawKey,
            threatCategory = 'High-risk scam',
            detectedSignals,
            signals,
            riskScore = 0
        } = reqBody || {};

        const normalizedPhone = normalizeE164Phone(to);
        if (!normalizedPhone) {
            return {
                httpStatus: 400,
                body: {
                    success: false,
                    status: DeliveryStatus.FAILED,
                    error: 'INVALID_OR_FORBIDDEN_RECIPIENT',
                    message: 'Recipient must be a valid non-emergency E.164 or 10-digit Indian mobile number.'
                }
            };
        }

        const cleanIncidentId = String(incidentId || '').trim();
        if (!cleanIncidentId) {
            return {
                httpStatus: 400,
                body: {
                    success: false,
                    status: DeliveryStatus.FAILED,
                    error: 'INCIDENT_ID_REQUIRED',
                    message: 'incidentId is required to bind idempotency and authorization.'
                }
            };
        }

        const signalCheck = validateAndSanitizeSignals(detectedSignals ?? signals);
        if (!signalCheck.valid) {
            return {
                httpStatus: 400,
                body: {
                    success: false,
                    status: DeliveryStatus.FAILED,
                    error: 'INVALID_DETECTED_SIGNALS',
                    message: signalCheck.error
                }
            };
        }

        const idempotencyKey = (typeof rawKey === 'string' && rawKey.trim())
            ? rawKey.trim().slice(0, 80)
            : computeIncidentIdempotencyKey({
                incidentId: cleanIncidentId,
                recipientPhone: normalizedPhone,
                authorizedAction
            });

        const recipientHash = hashPhone(normalizedPhone);

        // Phase 1: Atomic reservation, consent/revocation check, idempotency, and rate limit
        const reservation = await store.runExclusive((state) => {
            if (state.alertsByKey[idempotencyKey]) {
                return { existing: state.alertsByKey[idempotencyKey] };
            }

            const consent = state.recipients[recipientHash];
            if (!consent || !consent.ownerOptIn) {
                return {
                    rejected: {
                        httpStatus: 403,
                        status: DeliveryStatus.FAILED,
                        error: 'OWNER_OPT_IN_REQUIRED',
                        message: 'Owner opt-in is required before dispatching trusted-contact alerts.'
                    }
                };
            }
            if (consent.consentStatus !== ConsentStatus.VERIFIED) {
                return {
                    rejected: {
                        httpStatus: 403,
                        status: DeliveryStatus.FAILED,
                        error: consent.consentStatus === ConsentStatus.REVOKED ? 'RECIPIENT_REVOKED' : 'RECIPIENT_CONSENT_UNVERIFIED',
                        message: `Recipient consent status is ${consent.consentStatus}.`
                    }
                };
            }

            const now = Date.now();
            const recent = (state.recipientTimestamps[recipientHash] || []).filter((ts) => (now - ts) <= 3_600_000);
            state.recipientTimestamps[recipientHash] = recent;

            if (recent.some((ts) => (now - ts) < cooldownMs)) {
                return {
                    rejected: {
                        httpStatus: 429,
                        status: DeliveryStatus.FAILED,
                        error: 'COOLDOWN_ACTIVE',
                        message: 'Cooldown active for this trusted recipient.'
                    }
                };
            }
            if (recent.length >= maxPerHour) {
                return {
                    rejected: {
                        httpStatus: 429,
                        status: DeliveryStatus.FAILED,
                        error: 'RATE_LIMIT_EXCEEDED',
                        message: 'Hourly trusted-contact alert rate limit reached.'
                    }
                };
            }

            if (!transport.isConfigured()) {
                return {
                    rejected: {
                        httpStatus: 503,
                        status: DeliveryStatus.NOT_CONFIGURED,
                        error: 'SMS_PROVIDER_NOT_CONFIGURED',
                        message: 'Real SMS provider credentials/DLT templates are not configured on server.'
                    }
                };
            }

            // Reserve slot atomically before network I/O so concurrent requests cannot race past limits
            recent.push(now);
            state.recipientTimestamps[recipientHash] = recent;
            const prepared = {
                idempotencyKey,
                incidentId: cleanIncidentId,
                recipientHash,
                status: DeliveryStatus.QUEUED,
                provider: transport.name,
                providerMessageId: null,
                detectedSignals: signalCheck.signals,
                riskScore: Number(riskScore) || 0,
                createdAt: now,
                updatedAt: now
            };
            state.alertsByKey[idempotencyKey] = prepared;
            store._persistAtomic();
            return { prepared };
        });

        if (reservation.existing) {
            return {
                httpStatus: 200,
                body: {
                    success: reservation.existing.status === DeliveryStatus.PROVIDER_ACCEPTED ||
                        reservation.existing.status === DeliveryStatus.SENT ||
                        reservation.existing.status === DeliveryStatus.DELIVERED,
                    deduplicated: true,
                    ...reservation.existing
                }
            };
        }

        if (reservation.rejected) {
            return {
                httpStatus: reservation.rejected.httpStatus,
                body: {
                    success: false,
                    idempotencyKey,
                    ...reservation.rejected
                }
            };
        }

        // Re-check revocation immediately prior to transport call
        const latestConsent = await store.getRecipientConsent(normalizedPhone);
        if (!latestConsent || latestConsent.consentStatus !== ConsentStatus.VERIFIED) {
            const finalized = await store.runExclusive((state) => {
                const rec = state.alertsByKey[idempotencyKey];
                rec.status = DeliveryStatus.FAILED;
                rec.reason = 'RECIPIENT_REVOKED_DURING_DISPATCH';
                rec.updatedAt = Date.now();
                store._persistAtomic();
                return rec;
            });
            return {
                httpStatus: 403,
                body: { success: false, ...finalized }
            };
        }

        const smsBody = buildDltMinimalSmsBody({
            threatCategory,
            incidentId: cleanIncidentId,
            detectedSignals: signalCheck.signals
        });

        const smsReq = {
            idempotencyKey,
            incidentId: cleanIncidentId,
            to: normalizedPhone,
            threatCategory: redactSensitiveText(threatCategory),
            detectedSignals: signalCheck.signals,
            body: smsBody
        };

        let dispatchRes = null;
        for (let attempt = 0; attempt <= maxRetries; attempt++) {
            dispatchRes = await transport.sendSms(smsReq);
            if (dispatchRes.accepted || dispatchRes.status === DeliveryStatus.FAILED || dispatchRes.status === DeliveryStatus.NOT_CONFIGURED) {
                break;
            }
        }

        const finalRecord = await store.runExclusive((state) => {
            const rec = state.alertsByKey[idempotencyKey];
            rec.status = dispatchRes.status;
            rec.provider = dispatchRes.provider;
            rec.providerMessageId = dispatchRes.providerMessageId || null;
            rec.reason = dispatchRes.error || dispatchRes.status;
            rec.updatedAt = Date.now();
            if (rec.providerMessageId) {
                state.alertsByProviderId[rec.providerMessageId] = idempotencyKey;
            }
            // If transport failed definitively before provider acceptance, release rate-limit timestamp? Keep fail-safe or keep bounded
            store._persistAtomic();
            return rec;
        });

        const httpStatus = finalRecord.status === DeliveryStatus.PROVIDER_ACCEPTED || finalRecord.status === DeliveryStatus.SENT
            ? 202
            : (finalRecord.status === DeliveryStatus.NOT_CONFIGURED ? 503 : 502);

        return {
            httpStatus,
            body: {
                success: Boolean(dispatchRes.accepted),
                delivered: false, // NEVER equate provider acceptance with final handset delivery
                isSimulatedDelivery: finalRecord.provider === 'sandbox-controlled-recipient',
                ...finalRecord
            }
        };
    }

    async function handleDeliveryWebhook({ provider, headers, rawUrl, rawBody, parsedBody }) {
        const prov = String(provider || '').toLowerCase();
        let verified = false;
        let providerMessageId = '';
        let rawStatus = '';

        if (prov === 'twilio') {
            verified = callbackVerifier.verifyTwilioSignature({
                signatureHeader: headers['x-twilio-signature'],
                fullUrl: rawUrl,
                params: parsedBody
            });
            providerMessageId = String(parsedBody.MessageSid || parsedBody.SmsSid || '');
            rawStatus = String(parsedBody.MessageStatus || parsedBody.SmsStatus || '').toLowerCase();
        } else if (prov === 'msg91') {
            verified = callbackVerifier.verifyMsg91Signature({
                signatureHeader: headers['x-msg91-signature'],
                rawBodyString: rawBody
            });
            providerMessageId = String(parsedBody.request_id || parsedBody.requestId || '');
            rawStatus = String(parsedBody.status || parsedBody.desc || '').toLowerCase();
        } else if (prov === 'sandbox') {
            verified = callbackVerifier.verifySandboxSignature({
                signatureHeader: headers['x-sandbox-signature'],
                rawBodyString: rawBody
            });
            providerMessageId = String(parsedBody.receiptId || parsedBody.providerMessageId || '');
            rawStatus = String(parsedBody.status || 'delivered').toLowerCase();
        }

        if (!verified) {
            return { httpStatus: 401, body: { error: 'INVALID_CALLBACK_SIGNATURE' } };
        }
        if (!providerMessageId) {
            return { httpStatus: 400, body: { error: 'MISSING_PROVIDER_MESSAGE_ID' } };
        }

        const mappedStatus = rawStatus.includes('deliv')
            ? DeliveryStatus.DELIVERED
            : (rawStatus.includes('sent') || rawStatus.includes('submit'))
                ? DeliveryStatus.SENT
                : (rawStatus.includes('fail') || rawStatus.includes('undeliv') || rawStatus.includes('reject'))
                    ? DeliveryStatus.FAILED
                    : DeliveryStatus.UNKNOWN;

        const updated = await store.runExclusive((state) => {
            const key = state.alertsByProviderId[providerMessageId];
            if (!key || !state.alertsByKey[key]) return null;
            const rec = state.alertsByKey[key];
            rec.status = mappedStatus;
            rec.reason = `CALLBACK_${rawStatus.toUpperCase()}`;
            rec.updatedAt = Date.now();
            store._persistAtomic();
            return rec;
        });

        if (!updated) {
            return { httpStatus: 404, body: { error: 'ALERT_NOT_FOUND' } };
        }
        return { httpStatus: 200, body: { success: true, ...updated } };
    }

    return {
        dispatchAlert,
        handleDeliveryWebhook,
        store,
        transport
    };
}

module.exports = {
    DeliveryStatus,
    ConsentStatus,
    normalizeE164Phone,
    hashPhone,
    redactSensitiveText,
    validateAndSanitizeSignals,
    buildDltMinimalSmsBody,
    computeIncidentIdempotencyKey,
    PersistentAlertStore,
    ProviderCallbackVerifier,
    TrustedContactTransport,
    Msg91SmsTransport,
    TwilioSmsTransport,
    SandboxWebhookSmsTransport,
    selectConfiguredTransport,
    createTrustedAlertsController
};
