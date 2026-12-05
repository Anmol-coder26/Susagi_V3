const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const express = require('express');

const ConsentStatus = Object.freeze({
    UNVERIFIED: 'UNVERIFIED',
    VERIFIED: 'VERIFIED',
    REVOKED: 'REVOKED',
});

const CallStatus = Object.freeze({
    NOT_CONFIGURED: 'NOT_CONFIGURED',
    BLOCKED_POLICY: 'BLOCKED_POLICY',
    CANCELLED: 'CANCELLED',
    PROVIDER_ACCEPTED: 'PROVIDER_ACCEPTED',
    RINGING: 'RINGING',
    ANSWERED: 'ANSWERED',
    COMPLETED: 'COMPLETED',
    NO_ANSWER: 'NO_ANSWER',
    BUSY: 'BUSY',
    FAILED: 'FAILED',
    USER_DIALER_REQUIRED: 'USER_DIALER_REQUIRED',
});

const TERMINAL_OR_ACTIVE_QUOTA_STATUSES = new Set([
    CallStatus.PROVIDER_ACCEPTED,
    CallStatus.RINGING,
    CallStatus.ANSWERED,
    CallStatus.COMPLETED,
    CallStatus.NO_ANSWER,
    CallStatus.BUSY,
]);

const EMERGENCY_SHORT_CODES = new Set([
    '100',
    '101',
    '102',
    '108',
    '1090',
    '1091',
    '1098',
    '112',
    '181',
    '1930',
    '911',
    '999',
]);

function normalizePhone(raw) {
    if (!raw || typeof raw !== 'string') return '';
    const trimmed = raw.trim();
    const digits = trimmed.replace(/\D/g, '');
    if (!digits) return '';
    if (EMERGENCY_SHORT_CODES.has(digits)) return digits;
    if (digits.startsWith('91') && EMERGENCY_SHORT_CODES.has(digits.slice(2))) {
        return digits.slice(2);
    }
    if (trimmed.startsWith('+') && digits.length >= 8 && digits.length <= 15) {
        return `+${digits}`;
    }
    if (digits.length === 10) {
        return `+91${digits}`;
    }
    if (digits.length === 12 && digits.startsWith('91')) {
        return `+${digits}`;
    }
    return digits.length >= 7 && digits.length <= 15 ? `+${digits}` : '';
}

function isEmergencyNumber(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const digits = raw.replace(/\D/g, '');
    if (EMERGENCY_SHORT_CODES.has(digits)) return true;
    if (digits.startsWith('91') && EMERGENCY_SHORT_CODES.has(digits.slice(2))) return true;
    return false;
}

function escapeXml(text) {
    return String(text || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');
}

function redactSensitiveContext(raw) {
    if (!raw || typeof raw !== 'string') return '';
    return raw
        .replace(/\b(?:otp|pin|mpin|cvv|passcode|password)\s*(?:is|:|=)?\s*\d{4,8}\b/gi, '[REDACTED_SECRET]')
        .replace(/\b\d{4,8}\s*(?:is\s+your\s+)?(?:otp|pin|mpin|verification\s+code)\b/gi, '[REDACTED_SECRET]')
        .replace(/\b[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+\b/g, '[REDACTED_HANDLE]')
        .replace(/(?<!\w)(?:\+?91[-\s]?)?[6-9]\d{9}(?!\w)/g, '[REDACTED_PHONE]')
        .replace(/\b(?:\d[ -]*?){12,19}\b/g, '[REDACTED_ID]')
        .trim()
        .slice(0, 240);
}

function buildAutomatedSafetyTwiml({ incidentId, protectedUserLabel, riskBand, threatSummary }) {
    const safeUser = escapeXml(redactSensitiveContext(protectedUserLabel || 'your family member') || 'your family member');
    const safeBand = escapeXml(String(riskBand || 'HIGH').toUpperCase());
    const safeSummary = escapeXml(redactSensitiveContext(threatSummary || 'Potential scam or coercion risk detected during a call.'));
    const safeIncident = escapeXml(String(incidentId || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40));

    const spokenText = [
        `Hello. This is an automated safety notification from SuSagi Guardian, not an emergency service or law enforcement officer.`,
        `A ${safeBand} risk scam warning was triggered for ${safeUser}.`,
        `Incident reference ${safeIncident || 'unavailable'}.`,
        `Context summary: ${safeSummary}.`,
        `Please check in directly with ${safeUser} through a trusted phone call to confirm they are safe.`,
    ].join(' ');

    return `<?xml version="1.0" encoding="UTF-8"?><Response><Say language="en-IN" voice="alice">${spokenText}</Say><Pause length="1"/><Say language="en-IN" voice="alice">Repeating: automated SuSagi Guardian safety alert for ${safeUser}. Please verify their wellbeing directly.</Say></Response>`;
}

class ProtectiveCallTransport {
    constructor(mode = 'abstract') {
        this.mode = mode;
    }

    isConfigured() {
        return false;
    }

    async placeCall(_payload) {
        return {
            status: CallStatus.NOT_CONFIGURED,
            provider: this.mode,
            configured: false,
            error: 'Protective call transport is abstract/unconfigured',
        };
    }

    async cancelCall(_providerCallSid) {
        return { cancelled: false, reason: 'Transport unconfigured' };
    }
}

class TwilioVoiceCallTransport extends ProtectiveCallTransport {
    constructor(config = {}) {
        super('twilio-voice');
        this.accountSid = config.accountSid || process.env.TWILIO_ACCOUNT_SID || '';
        this.authToken = config.authToken || process.env.TWILIO_AUTH_TOKEN || '';
        this.fromNumber = config.fromNumber || process.env.TWILIO_VOICE_FROM_NUMBER || process.env.TWILIO_FROM_NUMBER || '';
        this.statusCallbackUrl = config.statusCallbackUrl || process.env.TWILIO_VOICE_STATUS_CALLBACK_URL || '';
        this.fetchImpl = config.fetchImpl || global.fetch;
    }

    isConfigured() {
        return Boolean(
            this.accountSid &&
            this.authToken &&
            this.fromNumber &&
            !this.accountSid.startsWith('YOUR_') &&
            !this.authToken.startsWith('YOUR_')
        );
    }

    async placeCall({ to, twiml, timeoutSeconds = 30 }) {
        if (!this.isConfigured()) {
            return {
                status: CallStatus.NOT_CONFIGURED,
                provider: this.mode,
                configured: false,
                error: 'Twilio Voice credentials (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_VOICE_FROM_NUMBER) are not configured',
            };
        }

        const params = new URLSearchParams();
        params.set('To', to);
        params.set('From', this.fromNumber);
        params.set('Twiml', twiml);
        params.set('Timeout', String(Math.max(15, Math.min(60, Number(timeoutSeconds) || 30))));
        if (this.statusCallbackUrl) {
            params.set('StatusCallback', this.statusCallbackUrl);
            params.set('StatusCallbackEvent', 'initiated ringing answered completed');
        }

        const authHeader = `Basic ${Buffer.from(`${this.accountSid}:${this.authToken}`).toString('base64')}`;
        const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(this.accountSid)}/Calls.json`;
        try {
            const response = await this.fetchImpl(url, {
                method: 'POST',
                headers: {
                    Authorization: authHeader,
                    'Content-Type': 'application/x-www-form-urlencoded',
                },
                body: params.toString(),
                signal: AbortSignal.timeout(10000),
            });
            const bodyText = await response.text();
            let parsed = {};
            try {
                parsed = JSON.parse(bodyText);
            } catch (_e) {
                parsed = { raw: bodyText };
            }

            if (response.ok) {
                return {
                    status: CallStatus.PROVIDER_ACCEPTED,
                    provider: this.mode,
                    configured: true,
                    providerCallSid: parsed.sid || null,
                    providerStatus: parsed.status || 'queued',
                };
            }
            return {
                status: CallStatus.FAILED,
                provider: this.mode,
                configured: true,
                httpStatus: response.status,
                error: parsed.message || `Twilio Voice HTTP ${response.status}`,
            };
        } catch (err) {
            return {
                status: CallStatus.FAILED,
                provider: this.mode,
                configured: true,
                error: err.message,
            };
        }
    }

    async cancelCall(providerCallSid) {
        if (!this.isConfigured() || !providerCallSid) {
            return { cancelled: false, reason: 'Missing provider credentials or CallSid' };
        }
        const authHeader = `Basic ${Buffer.from(`${this.accountSid}:${this.authToken}`).toString('base64')}`;
        const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(this.accountSid)}/Calls/${encodeURIComponent(providerCallSid)}.json`;
        try {
            const params = new URLSearchParams();
            params.set('Status', 'canceled');
            const response = await this.fetchImpl(url, {
                method: 'POST',
                headers: {
                    Authorization: authHeader,
                    'Content-Type': 'application/x-www-form-urlencoded',
                },
                body: params.toString(),
                signal: AbortSignal.timeout(8000),
            });
            return { cancelled: response.ok, httpStatus: response.status };
        } catch (err) {
            return { cancelled: false, reason: err.message };
        }
    }
}

function computeTwilioSignature(authToken, fullUrl, formParams = {}) {
    const sortedKeys = Object.keys(formParams).sort();
    let base = fullUrl;
    for (const key of sortedKeys) {
        base += `${key}${formParams[key] ?? ''}`;
    }
    return crypto.createHmac('sha1', authToken).update(base, 'utf8').digest('base64');
}

function verifyTwilioSignature({ authToken, signatureHeader, fullUrl, formParams }) {
    if (!authToken || !signatureHeader || !fullUrl) return false;
    const expected = computeTwilioSignature(authToken, fullUrl, formParams);
    const a = Buffer.from(String(signatureHeader), 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
}

function mapTwilioCallStatus(providerStatus) {
    const s = String(providerStatus || '').toLowerCase();
    if (s === 'queued' || s === 'initiated') return CallStatus.PROVIDER_ACCEPTED;
    if (s === 'ringing') return CallStatus.RINGING;
    if (s === 'in-progress' || s === 'answered') return CallStatus.ANSWERED;
    if (s === 'completed') return CallStatus.COMPLETED;
    if (s === 'no-answer') return CallStatus.NO_ANSWER;
    if (s === 'busy') return CallStatus.BUSY;
    if (s === 'canceled' || s === 'cancelled') return CallStatus.CANCELLED;
    if (s === 'failed') return CallStatus.FAILED;
    return CallStatus.FAILED;
}

class ProtectiveCallStore {
    constructor(storeFilePath) {
        this.storeFilePath = storeFilePath || path.join(os.tmpdir(), 'susagi-protective-calls.json');
        this.lockPromise = Promise.resolve();
        this.inFlight = new Map();
        this.state = this._load();
    }

    _load() {
        try {
            if (fs.existsSync(this.storeFilePath)) {
                const raw = fs.readFileSync(this.storeFilePath, 'utf8');
                const parsed = JSON.parse(raw);
                return {
                    recipients: parsed.recipients || {},
                    records: parsed.records || {},
                    callHistory: parsed.callHistory || {},
                    cancelledKeys: Array.isArray(parsed.cancelledKeys) ? parsed.cancelledKeys : [],
                };
            }
        } catch (_e) {
            // Start cleanly if store does not exist or is unreadable.
        }
        return {
            recipients: {},
            records: {},
            callHistory: {},
            cancelledKeys: [],
        };
    }

    _persist() {
        const dir = path.dirname(this.storeFilePath);
        fs.mkdirSync(dir, { recursive: true });
        const tmpFile = `${this.storeFilePath}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(tmpFile, JSON.stringify(this.state, null, 2), 'utf8');
        fs.renameSync(tmpFile, this.storeFilePath);
    }

    withLock(fn) {
        const next = this.lockPromise.then(fn, fn);
        this.lockPromise = next.catch(() => {});
        return next;
    }

    setRecipientConsent(phone, consentStatus, evidence = '') {
        return this.withLock(async () => {
            const normalized = normalizePhone(phone);
            if (!normalized) throw new Error('Invalid phone number for consent registration');
            if (!Object.values(ConsentStatus).includes(consentStatus)) {
                throw new Error(`Invalid consentStatus: ${consentStatus}`);
            }
            this.state.recipients[normalized] = {
                phone: normalized,
                consentStatus,
                evidence: String(evidence || '').slice(0, 120),
                updatedAt: Date.now(),
            };
            this._persist();
            return this.state.recipients[normalized];
        });
    }

    getRecipientConsent(phone) {
        const normalized = normalizePhone(phone);
        return this.state.recipients[normalized] || {
            phone: normalized,
            consentStatus: ConsentStatus.UNVERIFIED,
            updatedAt: 0,
        };
    }

    markCancelled(idempotencyKey, reason = 'Cancelled before placement') {
        return this.withLock(async () => {
            if (!this.state.cancelledKeys.includes(idempotencyKey)) {
                this.state.cancelledKeys.push(idempotencyKey);
            }
            const existing = this.state.records[idempotencyKey];
            if (existing) {
                existing.status = CallStatus.CANCELLED;
                existing.cancelReason = reason;
                existing.updatedAt = Date.now();
            } else {
                this.state.records[idempotencyKey] = {
                    idempotencyKey,
                    status: CallStatus.CANCELLED,
                    cancelReason: reason,
                    updatedAt: Date.now(),
                };
            }
            this._persist();
            return this.state.records[idempotencyKey];
        });
    }

    getRecord(idempotencyKey) {
        return this.state.records[idempotencyKey] || null;
    }

    findByProviderSid(providerCallSid) {
        if (!providerCallSid) return null;
        return Object.values(this.state.records).find((r) => r.providerCallSid === providerCallSid) || null;
    }
}

class ProtectiveCallService {
    constructor({
        store,
        transport,
        cooldownMs = 30 * 60 * 1000,
        maxCallsPerDay = 3,
        minRiskScore = 80,
    } = {}) {
        this.store = store || new ProtectiveCallStore();
        this.transport = transport || new TwilioVoiceCallTransport();
        this.cooldownMs = cooldownMs;
        this.maxCallsPerDay = maxCallsPerDay;
        this.minRiskScore = minRiskScore;
    }

    async initiateProtectiveCall(request, options = {}) {
        const {
            idempotencyKey,
            incidentId,
            to,
            protectedUserLabel,
            riskBand = 'HIGH',
            riskScore = 0,
            threatSummary = '',
            protectiveCallingOptIn = false,
            consentStatus,
            expiresAt,
            nowMs = Date.now(),
        } = request || {};

        if (!idempotencyKey || !incidentId) {
            return {
                httpStatus: 400,
                status: CallStatus.BLOCKED_POLICY,
                reason: 'idempotencyKey and incidentId are required',
            };
        }

        // Deduplicate concurrent identical requests atomically.
        if (this.store.inFlight.has(idempotencyKey)) {
            const inFlightResult = await this.store.inFlight.get(idempotencyKey);
            return { ...inFlightResult, deduplicated: true };
        }

        const workPromise = this._executeCallFlow({
            idempotencyKey,
            incidentId,
            to,
            protectedUserLabel,
            riskBand,
            riskScore,
            threatSummary,
            protectiveCallingOptIn,
            consentStatus,
            expiresAt,
            nowMs,
            beforeTransportHook: options.beforeTransportHook,
        });
        this.store.inFlight.set(idempotencyKey, workPromise);
        try {
            return await workPromise;
        } finally {
            this.store.inFlight.delete(idempotencyKey);
        }
    }

    async _executeCallFlow(req) {
        // Phase 1 (locked): validate policy, check cancellation/revocation/cooldown/daily cap/idempotency.
        const gateResult = await this.store.withLock(async () => {
            const existing = this.store.state.records[req.idempotencyKey];
            if (existing) {
                return { immediate: true, result: { ...existing, deduplicated: true, httpStatus: existing.httpStatus || 200 } };
            }
            if (this.store.state.cancelledKeys.includes(req.idempotencyKey)) {
                const cancelledRecord = {
                    httpStatus: 200,
                    idempotencyKey: req.idempotencyKey,
                    incidentId: req.incidentId,
                    status: CallStatus.CANCELLED,
                    reason: 'Protective call was explicitly cancelled before placement',
                    updatedAt: req.nowMs,
                };
                this.store.state.records[req.idempotencyKey] = cancelledRecord;
                this.store._persist();
                return { immediate: true, result: cancelledRecord };
            }

            if (isEmergencyNumber(req.to)) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 403,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        reason: 'Emergency numbers cannot be auto-dialed; require explicit user dialer action',
                        requiresUserDialer: true,
                    },
                };
            }

            const normalizedTo = normalizePhone(req.to);
            if (!normalizedTo) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 400,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        reason: 'Invalid trusted contact phone number',
                    },
                };
            }

            if (req.protectiveCallingOptIn !== true) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 403,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        reason: 'Separate protectiveCallingOptIn is required for outbound voice calling',
                    },
                };
            }

            const storedConsent = this.store.getRecipientConsent(normalizedTo).consentStatus;
            const effectiveConsent = storedConsent === ConsentStatus.REVOKED
                ? ConsentStatus.REVOKED
                : (storedConsent === ConsentStatus.VERIFIED
                    ? ConsentStatus.VERIFIED
                    : (req.consentStatus === ConsentStatus.VERIFIED ? ConsentStatus.VERIFIED : ConsentStatus.UNVERIFIED));

            if (effectiveConsent !== ConsentStatus.VERIFIED) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 403,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        consentStatus: effectiveConsent,
                        reason: effectiveConsent === ConsentStatus.REVOKED
                            ? 'Trusted contact consent was revoked'
                            : 'Trusted contact consent is not verified',
                    },
                };
            }

            const upperBand = String(req.riskBand || '').toUpperCase();
            if (upperBand !== 'HIGH' && upperBand !== 'CRITICAL' && Number(req.riskScore) < this.minRiskScore) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 403,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        reason: 'Protective calling requires HIGH or CRITICAL confirmed risk',
                    },
                };
            }

            if (req.expiresAt && req.nowMs > Number(req.expiresAt)) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 409,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        reason: 'Protective call authorization expired before execution',
                    },
                };
            }

            const history = (this.store.state.callHistory[normalizedTo] || []).filter(
                (entry) => TERMINAL_OR_ACTIVE_QUOTA_STATUSES.has(entry.status) && req.nowMs - entry.timestamp < 24 * 60 * 60 * 1000
            );
            this.store.state.callHistory[normalizedTo] = history;

            const latest = history[history.length - 1];
            if (latest && req.nowMs - latest.timestamp < this.cooldownMs) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 429,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        reason: 'Cooldown active for this trusted contact',
                        retryAfterMs: this.cooldownMs - (req.nowMs - latest.timestamp),
                    },
                };
            }

            if (history.length >= this.maxCallsPerDay) {
                return {
                    immediate: true,
                    result: {
                        httpStatus: 429,
                        idempotencyKey: req.idempotencyKey,
                        incidentId: req.incidentId,
                        status: CallStatus.BLOCKED_POLICY,
                        reason: `Daily limit of ${this.maxCallsPerDay} protective calls reached`,
                    },
                };
            }

            if (!this.transport.isConfigured()) {
                const unconfiguredRecord = {
                    httpStatus: 503,
                    idempotencyKey: req.idempotencyKey,
                    incidentId: req.incidentId,
                    to: normalizedTo,
                    status: CallStatus.NOT_CONFIGURED,
                    configured: false,
                    provider: this.transport.mode,
                    reason: 'Outbound voice transport credentials are not configured; use user-confirmed dialer fallback',
                    requiresUserDialer: true,
                    updatedAt: req.nowMs,
                };
                return { immediate: true, result: unconfiguredRecord };
            }

            // Reserve pending slot so concurrent same-recipient bursts obey cooldown/cap safely.
            const reservation = {
                idempotencyKey: req.idempotencyKey,
                incidentId: req.incidentId,
                to: normalizedTo,
                status: 'PENDING_DISPATCH',
                timestamp: req.nowMs,
            };
            this.store.state.callHistory[normalizedTo].push({
                idempotencyKey: req.idempotencyKey,
                incidentId: req.incidentId,
                status: CallStatus.PROVIDER_ACCEPTED, // tentatively reserved against quota until failure/cancel
                timestamp: req.nowMs,
            });
            this.store.state.records[req.idempotencyKey] = reservation;
            this.store._persist();
            return { immediate: false, normalizedTo };
        });

        if (gateResult.immediate) {
            return gateResult.result;
        }

        if (typeof req.beforeTransportHook === 'function') {
            await req.beforeTransportHook();
        }

        // Re-check cancellation, expiry, and revocation immediately before external dial.
        const preDialGate = await this.store.withLock(async () => {
            const consentNow = this.store.getRecipientConsent(gateResult.normalizedTo).consentStatus;
            if (consentNow === ConsentStatus.REVOKED) {
                this._releaseReservation(gateResult.normalizedTo, req.idempotencyKey);
                const record = {
                    httpStatus: 403,
                    idempotencyKey: req.idempotencyKey,
                    incidentId: req.incidentId,
                    to: gateResult.normalizedTo,
                    status: CallStatus.BLOCKED_POLICY,
                    reason: 'Consent revoked immediately before dialing',
                    updatedAt: Date.now(),
                };
                this.store.state.records[req.idempotencyKey] = record;
                this.store._persist();
                return record;
            }
            if (this.store.state.cancelledKeys.includes(req.idempotencyKey)) {
                this._releaseReservation(gateResult.normalizedTo, req.idempotencyKey);
                const record = {
                    httpStatus: 200,
                    idempotencyKey: req.idempotencyKey,
                    incidentId: req.incidentId,
                    to: gateResult.normalizedTo,
                    status: CallStatus.CANCELLED,
                    reason: 'Protective call cancelled immediately before dialing',
                    updatedAt: Date.now(),
                };
                this.store.state.records[req.idempotencyKey] = record;
                this.store._persist();
                return record;
            }
            if (req.expiresAt && Date.now() > Number(req.expiresAt)) {
                this._releaseReservation(gateResult.normalizedTo, req.idempotencyKey);
                const record = {
                    httpStatus: 409,
                    idempotencyKey: req.idempotencyKey,
                    incidentId: req.incidentId,
                    to: gateResult.normalizedTo,
                    status: CallStatus.BLOCKED_POLICY,
                    reason: 'Authorization expired immediately before dialing',
                    updatedAt: Date.now(),
                };
                this.store.state.records[req.idempotencyKey] = record;
                this.store._persist();
                return record;
            }
            return null;
        });

        if (preDialGate) {
            return preDialGate;
        }

        const twiml = buildAutomatedSafetyTwiml({
            incidentId: req.incidentId,
            protectedUserLabel: req.protectedUserLabel,
            riskBand: req.riskBand,
            threatSummary: req.threatSummary,
        });
        const transportResult = await this.transport.placeCall({
            to: gateResult.normalizedTo,
            twiml,
        });

        return this.store.withLock(async () => {
            if (!TERMINAL_OR_ACTIVE_QUOTA_STATUSES.has(transportResult.status)) {
                this._releaseReservation(gateResult.normalizedTo, req.idempotencyKey);
            } else {
                const entry = (this.store.state.callHistory[gateResult.normalizedTo] || []).find(
                    (e) => e.idempotencyKey === req.idempotencyKey
                );
                if (entry) entry.status = transportResult.status;
            }
            const httpStatus = transportResult.status === CallStatus.PROVIDER_ACCEPTED
                ? 202
                : (transportResult.status === CallStatus.NOT_CONFIGURED ? 503 : 502);
            const finalRecord = {
                httpStatus,
                idempotencyKey: req.idempotencyKey,
                incidentId: req.incidentId,
                to: gateResult.normalizedTo,
                status: transportResult.status,
                provider: transportResult.provider || this.transport.mode,
                configured: transportResult.configured !== false,
                providerCallSid: transportResult.providerCallSid || null,
                error: transportResult.error || null,
                twimlPreviewRedacted: redactSensitiveContext(req.threatSummary),
                updatedAt: Date.now(),
            };
            this.store.state.records[req.idempotencyKey] = finalRecord;
            this.store._persist();
            return finalRecord;
        });
    }

    _releaseReservation(normalizedTo, idempotencyKey) {
        const list = this.store.state.callHistory[normalizedTo] || [];
        this.store.state.callHistory[normalizedTo] = list.filter((e) => e.idempotencyKey !== idempotencyKey);
    }

    async cancelProtectiveCall(idempotencyKey, reason = 'Cancelled by user or policy') {
        const record = this.store.getRecord(idempotencyKey);
        if (record && record.providerCallSid && (record.status === CallStatus.PROVIDER_ACCEPTED || record.status === CallStatus.RINGING)) {
            await this.transport.cancelCall(record.providerCallSid);
        }
        return this.store.markCancelled(idempotencyKey, reason);
    }

    async applyProviderWebhookStatus({ providerCallSid, callStatus }) {
        return this.store.withLock(async () => {
            const record = this.store.findByProviderSid(providerCallSid);
            if (!record) return null;
            const mapped = mapTwilioCallStatus(callStatus);
            record.status = mapped;
            record.providerStatus = String(callStatus || '');
            record.updatedAt = Date.now();
            const list = this.store.state.callHistory[record.to] || [];
            const item = list.find((e) => e.idempotencyKey === record.idempotencyKey);
            if (item) item.status = mapped;
            this.store._persist();
            return record;
        });
    }
}

function createProtectiveCallsRouter({ service, webhookAuthToken, authVerifier } = {}) {
    const callService = service || new ProtectiveCallService();
    const token = webhookAuthToken ?? process.env.TWILIO_AUTH_TOKEN ?? '';
    const router = express.Router();

    const requireAuth = (req, res, next) => {
        if (typeof authVerifier === 'function') {
            return authVerifier(req, res, next);
        }
        const configuredToken = process.env.PROTECTIVE_CALL_API_TOKEN || '';
        if (configuredToken) {
            const header = req.headers.authorization || '';
            if (header !== `Bearer ${configuredToken}`) {
                return res.status(401).json({ error: 'Unauthorized protective call request' });
            }
        }
        return next();
    };

    router.post('/alerts/trusted-contact/call', requireAuth, async (req, res) => {
        try {
            const result = await callService.initiateProtectiveCall(req.body);
            return res.status(result.httpStatus || 200).json(result);
        } catch (err) {
            return res.status(500).json({ status: CallStatus.FAILED, error: err.message });
        }
    });

    router.post('/alerts/trusted-contact/call/:idempotencyKey/cancel', requireAuth, async (req, res) => {
        try {
            const record = await callService.cancelProtectiveCall(
                req.params.idempotencyKey,
                req.body?.reason || 'Cancelled via API'
            );
            return res.json(record);
        } catch (err) {
            return res.status(500).json({ error: err.message });
        }
    });

    router.post('/alerts/trusted-contact/call/consent', requireAuth, async (req, res) => {
        try {
            const { phone, consentStatus, evidence } = req.body || {};
            const saved = await callService.store.setRecipientConsent(phone, consentStatus, evidence);
            return res.json(saved);
        } catch (err) {
            return res.status(400).json({ error: err.message });
        }
    });

    router.get('/alerts/trusted-contact/call/:idempotencyKey/status', requireAuth, (req, res) => {
        const record = callService.store.getRecord(req.params.idempotencyKey);
        if (!record) {
            return res.status(404).json({ error: 'Protective call record not found' });
        }
        return res.json(record);
    });

    router.post(
        '/alerts/trusted-contact/call/webhook/twilio',
        express.urlencoded({ extended: false }),
        async (req, res) => {
            if (!token) {
                return res.status(503).json({ error: 'Webhook verification token not configured' });
            }
            const sig = req.headers['x-twilio-signature'];
            const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
            const host = req.headers.host || 'localhost';
            const fullUrl = process.env.TWILIO_VOICE_STATUS_CALLBACK_URL || `${proto}://${host}${req.originalUrl}`;
            if (!verifyTwilioSignature({ authToken: token, signatureHeader: sig, fullUrl, formParams: req.body || {} })) {
                return res.status(403).json({ error: 'Invalid Twilio webhook signature' });
            }
            const updated = await callService.applyProviderWebhookStatus({
                providerCallSid: req.body?.CallSid,
                callStatus: req.body?.CallStatus,
            });
            if (!updated) {
                return res.status(404).json({ error: 'CallSid not found' });
            }
            return res.json({ ok: true, idempotencyKey: updated.idempotencyKey, status: updated.status });
        }
    );

    return { router, service: callService };
}

function mountProtectiveCallRoutes(app, options = {}) {
    const { router, service } = createProtectiveCallsRouter(options);
    app.use(router);
    return service;
}

module.exports = {
    ConsentStatus,
    CallStatus,
    EMERGENCY_SHORT_CODES,
    normalizePhone,
    isEmergencyNumber,
    redactSensitiveContext,
    buildAutomatedSafetyTwiml,
    ProtectiveCallTransport,
    TwilioVoiceCallTransport,
    computeTwilioSignature,
    verifyTwilioSignature,
    mapTwilioCallStatus,
    ProtectiveCallStore,
    ProtectiveCallService,
    createProtectiveCallsRouter,
    mountProtectiveCallRoutes,
};
