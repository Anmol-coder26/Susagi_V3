const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const COMPANION_PROVIDER_LABEL = 'LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS';
const PAIRING_TTL_MS = 30 * 60 * 1000;
const RECIPIENT_TOKEN_TTL_MS = 2 * 60 * 60 * 1000;

function sha256Hex(val) {
    return crypto.createHash('sha256').update(String(val || '')).digest('hex');
}

function constantTimeEqualsHex(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function redactAlertSummary(raw) {
    return String(raw || '')
        .replace(/\b\d{4,12}\b/g, '[REDACTED]')
        .replace(/(?:\+?91[- ]?)?[6-9]\d{9}/g, '[PHONE_REDACTED]')
        .replace(/https?:\/\/\S+/gi, '[URL_REDACTED]')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 120);
}

function recommendedActionForRisk(riskBand, rawAction) {
    const cleaned = redactAlertSummary(rawAction || '').slice(0, 64);
    if (cleaned) return cleaned;
    switch (String(riskBand || '').toUpperCase()) {
        case 'CRITICAL':
        case 'HIGH':
            return 'Call your contact independently via a known number to verify before any payment or OTP.';
        case 'MEDIUM':
            return 'Check in with your contact and remind them not to share OTPs or approve collect requests.';
        default:
            return 'No urgent action required. Keep this incident reference for awareness.';
    }
}

function generatePairingCode() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const bytes = crypto.randomBytes(8);
    let out = '';
    for (let i = 0; i < 8; i++) {
        out += alphabet[bytes[i] % alphabet.length];
    }
    return `SG-${out.slice(0, 4)}-${out.slice(4, 8)}`;
}

function createDevCompanionRouter({ authVerifier, dataPath }) {
    const express = require('express');
    const router = express.Router();
    const storePath = dataPath || path.join(__dirname, '..', '.data', 'dev_companion_store.json');

    let state = { enrollments: {}, pairings: {}, recipientSessions: {}, alerts: [] };
    let migratedLegacyPairings = false;
    try {
        if (fs.existsSync(storePath)) {
            const parsed = JSON.parse(fs.readFileSync(storePath, 'utf8'));
            if (parsed && typeof parsed === 'object') {
                const rawPairings = parsed.pairings || {};
                const cleanPairings = {};
                const cutoffMs = Date.now() - 24 * 60 * 60 * 1000;
                for (const [k, entry] of Object.entries(rawPairings)) {
                    if (!entry || typeof entry !== 'object') {
                        migratedLegacyPairings = true;
                        continue;
                    }
                    const hashKey = (typeof entry.pairingCodeHash === 'string' && entry.pairingCodeHash.length === 64)
                        ? entry.pairingCodeHash
                        : sha256Hex(String(k).trim().toUpperCase());
                    if (k !== hashKey) migratedLegacyPairings = true;
                    // Prune expired/revoked pairing entries older than 24h while keeping active/recent redemption hashes
                    const isOldInactive = (entry.expiresAtMs && entry.expiresAtMs < cutoffMs) &&
                        (entry.redeemedAtMs || entry.revokedAtMs || entry.expiresAtMs < cutoffMs);
                    if (isOldInactive) {
                        migratedLegacyPairings = true;
                        continue;
                    }
                    cleanPairings[hashKey] = {
                        ...entry,
                        pairingCodeHash: hashKey,
                    };
                }
                const cleanEnrollments = {};
                for (const [uid, enr] of Object.entries(parsed.enrollments || {})) {
                    if (enr && typeof enr === 'object') {
                        if (enr.pairingCode) migratedLegacyPairings = true;
                        cleanEnrollments[uid] = { ...enr, pairingCode: null };
                    }
                }
                state = {
                    enrollments: cleanEnrollments,
                    pairings: cleanPairings,
                    recipientSessions: parsed.recipientSessions || {},
                    alerts: Array.isArray(parsed.alerts) ? parsed.alerts : [],
                };
            }
        }
    } catch (_err) {}

    function persist() {
        try {
            fs.mkdirSync(path.dirname(storePath), { recursive: true });
            const tmp = `${storePath}.${process.pid}.tmp`;
            fs.writeFileSync(tmp, JSON.stringify(state, null, 2), 'utf8');
            fs.renameSync(tmp, storePath);
        } catch (_err) {}
    }

    if (migratedLegacyPairings) {
        persist();
    }

    function verifyRecipientToken(req, res, next) {
        const auth = String(req.headers.authorization || '');
        if (!auth.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'RECIPIENT_TOKEN_REQUIRED', provider: COMPANION_PROVIDER_LABEL });
        }
        const token = auth.slice('Bearer '.length).trim();
        if (!token.startsWith('tc_rcpt_')) {
            return res.status(403).json({ error: 'SCOPED_RECIPIENT_TOKEN_REQUIRED', provider: COMPANION_PROVIDER_LABEL });
        }
        const tokenHash = sha256Hex(token);
        const now = Date.now();
        let matched = null;
        for (const sess of Object.values(state.recipientSessions)) {
            if (constantTimeEqualsHex(sess.tokenHash, tokenHash)) {
                matched = sess;
                break;
            }
        }
        if (!matched) {
            return res.status(401).json({ error: 'INVALID_RECIPIENT_TOKEN', provider: COMPANION_PROVIDER_LABEL });
        }
        if (matched.revokedAtMs) {
            return res.status(403).json({ error: 'PAIRING_REVOKED', provider: COMPANION_PROVIDER_LABEL });
        }
        if (matched.expiresAtMs <= now) {
            return res.status(401).json({ error: 'RECIPIENT_TOKEN_EXPIRED', provider: COMPANION_PROVIDER_LABEL });
        }
        const enrollment = state.enrollments[matched.ownerUid];
        if (!enrollment || enrollment.status !== 'ENROLLED_ACTIVE' || enrollment.contactId !== matched.contactId) {
            return res.status(403).json({ error: 'CONTACT_REVOKED', provider: COMPANION_PROVIDER_LABEL });
        }
        req.recipient = matched;
        return next();
    }

    function appendTimeline(alert, nextState, extra = {}) {
        if (!Array.isArray(alert.timeline)) alert.timeline = [];
        const existsSame = alert.timeline.some((t) => t.state === nextState && (!extra.clientId || t.clientId === extra.clientId));
        if (!existsSame) {
            alert.timeline.push({ state: nextState, atMs: Date.now(), ...extra });
        }
    }

    // Serve the recipient companion web client (no admin key needed in browser!)
    router.get('/companion', (_req, res) => {
        const htmlPath = path.join(__dirname, '..', 'public', 'companion.html');
        if (!fs.existsSync(htmlPath)) {
            return res.status(404).send('Companion UI not found');
        }
        return res.type('html').send(fs.readFileSync(htmlPath, 'utf8'));
    });

    // SENDER: Enroll synthetic trusted contact with explicit consent & mint scoped pairing code
    router.post('/api/dev/companion/enroll', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const contactLabel = redactAlertSummary(req.body?.contactLabel || '').slice(0, 48);
        const synthetic = Boolean(req.body?.synthetic !== false);
        const explicitConsent = Boolean(req.body?.explicitConsent === true);
        if (!ownerUid || !contactLabel || !explicitConsent || !synthetic) {
            return res.status(400).json({
                error: 'EXPLICIT_SYNTHETIC_CONSENT_REQUIRED',
                provider: COMPANION_PROVIDER_LABEL,
            });
        }
        const now = Date.now();
        const existing = state.enrollments[ownerUid];
        const contactId = (existing && existing.status === 'ENROLLED_ACTIVE' && existing.contactLabel === contactLabel)
            ? existing.contactId
            : 'tc-' + crypto.randomUUID().replace(/-/g, '').slice(0, 12);

        const pairingCode = generatePairingCode();
        const pairingCodeHash = sha256Hex(pairingCode);
        const pairingExpiresAtMs = now + PAIRING_TTL_MS;
        // Directive 025 Phase 9: Store ONLY SHA-256 hash as key (zero plaintext pairing codes persisted on disk).
        state.pairings[pairingCodeHash] = {
            pairingCodeHash,
            ownerUid,
            contactId,
            contactLabel,
            createdAtMs: now,
            expiresAtMs: pairingExpiresAtMs,
            redeemedAtMs: null,
            revokedAtMs: null,
        };
        const persistedEnrollment = {
            ownerUid,
            contactId,
            contactLabel,
            synthetic: true,
            status: 'ENROLLED_ACTIVE',
            enrolledAtMs: now,
            paired: Boolean(existing && existing.contactId === contactId && existing.paired),
            pairedClientId: (existing && existing.contactId === contactId) ? (existing.pairedClientId || null) : null,
            // Directive 025 Phase 9: NEVER persist plaintext one-time pairing code to disk.
            pairingCode: null,
            pairingExpiresAtMs,
            provider: COMPANION_PROVIDER_LABEL,
        };
        state.enrollments[ownerUid] = persistedEnrollment;
        persist();
        return res.status(200).json({ ...persistedEnrollment, pairingCode });
    });

    router.get('/api/dev/companion/enrollment', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const enrollment = state.enrollments[ownerUid];
        if (!enrollment) {
            return res.status(200).json({ status: 'NOT_ENROLLED', provider: COMPANION_PROVIDER_LABEL });
        }
        return res.status(200).json({
            ...enrollment,
            provider: COMPANION_PROVIDER_LABEL,
        });
    });

    router.delete('/api/dev/companion/enroll', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const now = Date.now();
        if (state.enrollments[ownerUid]) {
            const cid = state.enrollments[ownerUid].contactId;
            state.enrollments[ownerUid].status = 'REVOKED';
            state.enrollments[ownerUid].revokedAtMs = now;
            state.enrollments[ownerUid].paired = false;
            for (const sess of Object.values(state.recipientSessions)) {
                if (sess.ownerUid === ownerUid && sess.contactId === cid) sess.revokedAtMs = now;
            }
            for (const p of Object.values(state.pairings)) {
                if (p.ownerUid === ownerUid && p.contactId === cid) p.revokedAtMs = now;
            }
            persist();
        }
        return res.status(200).json({ status: 'REVOKED', provider: COMPANION_PROVIDER_LABEL });
    });

    // RECIPIENT: Pair using ONLY the scoped pairing code (never requires admin CALLING_APP_KEY!)
    router.post('/api/dev/companion/pair', (req, res) => {
        const rawCode = String(req.body?.pairingCode || '').trim().toUpperCase();
        const rawCodeHash = sha256Hex(rawCode);
        const clientId = String(req.body?.clientId || ('browser-' + crypto.randomBytes(3).toString('hex')))
            .replace(/[^A-Za-z0-9_-]/g, '')
            .slice(0, 64);
        let pairing = null;
        for (const [k, entry] of Object.entries(state.pairings)) {
            if (entry && constantTimeEqualsHex(entry.pairingCodeHash || k, rawCodeHash)) {
                pairing = entry;
                break;
            }
        }
        if (!pairing) {
            return res.status(401).json({ error: 'INVALID_PAIRING_CODE', provider: COMPANION_PROVIDER_LABEL });
        }
        const now = Date.now();
        if (pairing.revokedAtMs) {
            return res.status(403).json({ error: 'PAIRING_REVOKED', provider: COMPANION_PROVIDER_LABEL });
        }
        if (pairing.expiresAtMs <= now) {
            return res.status(403).json({ error: 'PAIRING_CODE_EXPIRED', provider: COMPANION_PROVIDER_LABEL });
        }
        if (pairing.redeemedAtMs) {
            return res.status(409).json({ error: 'PAIRING_CODE_ALREADY_USED', provider: COMPANION_PROVIDER_LABEL });
        }
        const enrollment = state.enrollments[pairing.ownerUid];
        if (!enrollment || enrollment.status !== 'ENROLLED_ACTIVE') {
            return res.status(403).json({ error: 'CONTACT_REVOKED', provider: COMPANION_PROVIDER_LABEL });
        }

        pairing.redeemedAtMs = now;
        const recipientToken = 'tc_rcpt_' + crypto.randomBytes(24).toString('base64url');
        const sessionId = 'rcpt-sess-' + crypto.randomUUID().replace(/-/g, '').slice(0, 12);
        const expiresAtMs = now + RECIPIENT_TOKEN_TTL_MS;
        state.recipientSessions[sessionId] = {
            sessionId,
            tokenHash: sha256Hex(recipientToken),
            ownerUid: pairing.ownerUid,
            contactId: pairing.contactId,
            contactLabel: pairing.contactLabel,
            clientId,
            scope: 'recipient_alerts_only',
            createdAtMs: now,
            expiresAtMs,
            revokedAtMs: null,
            lastSeenAtMs: now,
        };
        enrollment.paired = true;
        enrollment.pairedClientId = clientId;
        enrollment.pairedAtMs = now;
        enrollment.pairingCode = null; // Clear redeemed one-time code
        persist();
        return res.status(200).json({
            recipientToken,
            sessionId,
            contactId: pairing.contactId,
            contactLabel: pairing.contactLabel,
            clientId,
            scope: 'recipient_alerts_only',
            expiresAtMs,
            provider: COMPANION_PROVIDER_LABEL,
        });
    });

    // SENDER: Dispatch authorized, idempotent, PII-redacted trusted-contact alert
    router.post('/api/dev/companion/alert', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const enrolled = state.enrollments[ownerUid];
        if (!enrolled || enrolled.status !== 'ENROLLED_ACTIVE') {
            return res.status(403).json({
                error: 'NO_CONSENTED_COMPANION_ENROLLED',
                status: 'DELIVERY_FAILED',
                provider: COMPANION_PROVIDER_LABEL,
            });
        }
        const now = Date.now();
        const authExpiresAt = Number(req.body?.authorizationExpiresAtMs || (now + 5 * 60 * 1000));
        if (!Number.isFinite(authExpiresAt) || authExpiresAt <= now) {
            return res.status(403).json({
                error: 'AUTHORIZATION_EXPIRED',
                status: 'DELIVERY_FAILED',
                provider: COMPANION_PROVIDER_LABEL,
            });
        }
        if (req.body?.explicitUserAuthorization !== true) {
            return res.status(403).json({
                error: 'EXPLICIT_USER_AUTHORIZATION_REQUIRED',
                status: 'DELIVERY_FAILED',
                provider: COMPANION_PROVIDER_LABEL,
            });
        }

        const incidentId = String(req.body?.incidentId || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64);
        const riskBand = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'].includes(String(req.body?.riskBand || '').toUpperCase())
            ? String(req.body.riskBand).toUpperCase()
            : 'HIGH';
        const threatCategory = redactAlertSummary(req.body?.threatCategory || 'Suspicious activity').slice(0, 48);
        const recommendedAction = recommendedActionForRisk(riskBand, req.body?.recommendedAction);
        const idempotencyKey = String(req.body?.idempotencyKey || `${ownerUid}:${incidentId}:${enrolled.contactId}`)
            .replace(/[^A-Za-z0-9:_-]/g, '')
            .slice(0, 96);

        if (!incidentId) {
            return res.status(400).json({ error: 'INCIDENT_ID_REQUIRED', provider: COMPANION_PROVIDER_LABEL });
        }

        const existing = state.alerts.find((a) => a.ownerUid === ownerUid && a.idempotencyKey === idempotencyKey);
        if (existing) {
            return res.status(200).json({ ...existing, deduplicated: true });
        }

        const createdAtMs = Number(req.body?.createdAtMs) > 0 ? Number(req.body.createdAtMs) : now;
        const alert = {
            alertId: 'comp-' + crypto.randomUUID().replace(/-/g, '').slice(0, 12),
            idempotencyKey,
            ownerUid,
            contactId: enrolled.contactId,
            contactLabel: enrolled.contactLabel,
            incidentId,
            riskBand,
            threatCategory,
            recommendedAction,
            // Strictly minimized payload: ZERO raw transcript, OTP, phone, or URL!
            message: `SuSagi Guardian Alert (${riskBand}): ${threatCategory} detected (Ref: ${incidentId}).`,
            status: 'BACKEND_ACCEPTED',
            provider: COMPANION_PROVIDER_LABEL,
            timeline: [
                { state: 'CREATED', atMs: createdAtMs },
                { state: 'AUTHORIZED', atMs: now },
                { state: 'QUEUED', atMs: now },
                { state: 'BACKEND_ACCEPTED', atMs: now },
            ],
            createdAtMs,
            authorizedAtMs: now,
            authorizationExpiresAtMs: authExpiresAt,
            receivedAtMs: null,
            acknowledgedAtMs: null,
            recipientClientId: null,
            deduplicated: false,
        };
        state.alerts.unshift(alert);
        state.alerts = state.alerts.slice(0, 150);
        persist();
        return res.status(201).json(alert);
    });

    // SENDER: Read alerts/delivery states for owner's incidents (NEVER mutates delivery state!)
    router.get('/api/dev/companion/alerts', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const matching = state.alerts.filter((a) => a.ownerUid === ownerUid);
        return res.status(200).json({
            provider: COMPANION_PROVIDER_LABEL,
            isCarrierSms: false,
            alerts: matching,
        });
    });

    router.get('/api/dev/companion/alerts/:alertId', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const alert = state.alerts.find((a) => a.alertId === req.params.alertId && a.ownerUid === ownerUid);
        if (!alert) return res.status(404).json({ error: 'ALERT_NOT_FOUND' });
        return res.status(200).json(alert);
    });

    // RECIPIENT: Read alerts strictly scoped to paired contactId (GET NEVER marks RECIPIENT_RECEIVED!)
    router.get('/api/dev/companion/recipient/alerts', verifyRecipientToken, (req, res) => {
        req.recipient.lastSeenAtMs = Date.now();
        const matching = state.alerts.filter(
            (a) => a.ownerUid === req.recipient.ownerUid && a.contactId === req.recipient.contactId
        );
        return res.status(200).json({
            provider: COMPANION_PROVIDER_LABEL,
            isCarrierSms: false,
            contactLabel: req.recipient.contactLabel,
            clientId: req.recipient.clientId,
            alerts: matching,
        });
    });

    // RECIPIENT: Explicit presentation receipt (fired ONLY after DOM render!)
    router.post('/api/dev/companion/recipient/alerts/:alertId/received', verifyRecipientToken, (req, res) => {
        const alert = state.alerts.find(
            (a) => a.alertId === req.params.alertId &&
                a.ownerUid === req.recipient.ownerUid &&
                a.contactId === req.recipient.contactId
        );
        if (!alert) return res.status(404).json({ error: 'ALERT_NOT_FOUND' });
        const renderedInDom = Boolean(req.body?.presentedToUser === true);
        if (!renderedInDom) {
            return res.status(400).json({ error: 'PRESENTATION_CONFIRMATION_REQUIRED' });
        }
        const now = Date.now();
        let alreadyReceived = Boolean(alert.receivedAtMs);
        if (!alert.receivedAtMs) {
            alert.receivedAtMs = now;
            alert.recipientClientId = req.recipient.clientId;
            if (alert.status === 'BACKEND_ACCEPTED' || alert.status === 'QUEUED' || alert.status === 'DELIVERY_PENDING') {
                alert.status = 'RECIPIENT_RECEIVED';
            }
            appendTimeline(alert, 'RECIPIENT_RECEIVED', { clientId: req.recipient.clientId });
            persist();
        }
        return res.status(200).json({ ...alert, alreadyReceived });
    });

    // RECIPIENT: Explicit user acknowledgement (idempotent!)
    router.post('/api/dev/companion/recipient/alerts/:alertId/ack', verifyRecipientToken, (req, res) => {
        const alert = state.alerts.find(
            (a) => a.alertId === req.params.alertId &&
                a.ownerUid === req.recipient.ownerUid &&
                a.contactId === req.recipient.contactId
        );
        if (!alert) return res.status(404).json({ error: 'ALERT_NOT_FOUND' });
        const now = Date.now();
        if (alert.status === 'RECIPIENT_ACKNOWLEDGED' && alert.acknowledgedAtMs) {
            return res.status(200).json({ ...alert, alreadyAcknowledged: true });
        }
        if (!alert.receivedAtMs) {
            alert.receivedAtMs = now;
            alert.recipientClientId = req.recipient.clientId;
            appendTimeline(alert, 'RECIPIENT_RECEIVED', { clientId: req.recipient.clientId });
        }
        alert.status = 'RECIPIENT_ACKNOWLEDGED';
        alert.acknowledgedAtMs = now;
        appendTimeline(alert, 'RECIPIENT_ACKNOWLEDGED', { clientId: req.recipient.clientId });
        persist();
        return res.status(200).json({ ...alert, alreadyAcknowledged: false });
    });

    // Legacy sender-only ack check route returns 403 unless explicit recipient token is used
    router.post('/api/dev/companion/alerts/:alertId/ack', (_req, res) => {
        return res.status(403).json({
            error: 'USE_SCOPED_RECIPIENT_ENDPOINT',
            message: 'Acknowledgement requires a paired recipient token on /api/dev/companion/recipient/alerts/:alertId/ack.',
            provider: COMPANION_PROVIDER_LABEL,
        });
    });

    return router;
}

module.exports = { createDevCompanionRouter, COMPANION_PROVIDER_LABEL };
