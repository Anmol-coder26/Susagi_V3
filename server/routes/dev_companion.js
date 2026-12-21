const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const COMPANION_PROVIDER_LABEL = 'LOCAL_COMPANION_ALERT_NOT_CARRIER_SMS';

function redactAlertSummary(raw) {
    return String(raw || '')
        .replace(/\b\d{4,12}\b/g, '[REDACTED]')
        .replace(/(?:\+?91[- ]?)?[6-9]\d{9}/g, '[PHONE_REDACTED]')
        .replace(/https?:\/\/\S+/gi, '[URL_REDACTED]')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 120);
}

function createDevCompanionRouter({ authVerifier, dataPath }) {
    const express = require('express');
    const router = express.Router();
    const storePath = dataPath || path.join(__dirname, '..', '.data', 'dev_companion_store.json');

    let state = { enrollments: {}, alerts: [] };
    try {
        if (fs.existsSync(storePath)) {
            const parsed = JSON.parse(fs.readFileSync(storePath, 'utf8'));
            if (parsed && typeof parsed === 'object') {
                state = {
                    enrollments: parsed.enrollments || {},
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

    router.get('/companion', (_req, res) => {
        const htmlPath = path.join(__dirname, '..', 'public', 'companion.html');
        if (!fs.existsSync(htmlPath)) {
            return res.status(404).send('Companion UI not found');
        }
        return res.type('html').send(fs.readFileSync(htmlPath, 'utf8'));
    });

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
        const enrollment = {
            ownerUid,
            contactId: 'tc-' + crypto.randomUUID().replace(/-/g, '').slice(0, 12),
            contactLabel,
            synthetic: true,
            status: 'ENROLLED_ACTIVE',
            enrolledAtMs: Date.now(),
            provider: COMPANION_PROVIDER_LABEL,
        };
        state.enrollments[ownerUid] = enrollment;
        persist();
        return res.status(200).json(enrollment);
    });

    router.delete('/api/dev/companion/enroll', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        if (state.enrollments[ownerUid]) {
            state.enrollments[ownerUid].status = 'REVOKED';
            state.enrollments[ownerUid].revokedAtMs = Date.now();
            persist();
        }
        return res.status(200).json({ status: 'REVOKED', provider: COMPANION_PROVIDER_LABEL });
    });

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
        const incidentId = String(req.body?.incidentId || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64);
        const riskBand = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'].includes(String(req.body?.riskBand || '').toUpperCase())
            ? String(req.body.riskBand).toUpperCase()
            : 'HIGH';
        const threatCategory = redactAlertSummary(req.body?.threatCategory || 'Suspicious activity').slice(0, 48);
        if (!incidentId) {
            return res.status(400).json({ error: 'INCIDENT_ID_REQUIRED', provider: COMPANION_PROVIDER_LABEL });
        }
        const now = Date.now();
        const alert = {
            alertId: 'comp-' + crypto.randomUUID().replace(/-/g, '').slice(0, 12),
            ownerUid,
            contactId: enrolled.contactId,
            contactLabel: enrolled.contactLabel,
            incidentId,
            riskBand,
            threatCategory,
            // Strictly minimized payload: zero raw transcript, OTP, phone, or URL!
            message: `SuSagi Guardian Alert (${riskBand}): ${threatCategory} detected for your consenting contact (Ref: ${incidentId}). Local companion alert — NOT carrier SMS.`,
            status: 'BACKEND_ACCEPTED',
            provider: COMPANION_PROVIDER_LABEL,
            timeline: [
                { state: 'ALERT_CREATED', atMs: now },
                { state: 'BACKEND_ACCEPTED', atMs: now },
            ],
            createdAtMs: now,
            receivedAtMs: null,
            acknowledgedAtMs: null,
            recipientClientId: null,
        };
        state.alerts.unshift(alert);
        state.alerts = state.alerts.slice(0, 100);
        persist();
        return res.status(201).json(alert);
    });

    router.get('/api/dev/companion/alerts', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const clientId = String(req.query.clientId || req.headers['x-companion-client-id'] || '').trim().slice(0, 64);
        const markReceived = String(req.query.markReceived || 'false') === 'true';
        const matching = state.alerts.filter((a) => a.ownerUid === ownerUid);
        let changed = false;
        if (markReceived && clientId) {
            const now = Date.now();
            for (const a of matching) {
                if (a.status === 'BACKEND_ACCEPTED') {
                    a.status = 'RECIPIENT_RECEIVED';
                    a.receivedAtMs = now;
                    a.recipientClientId = clientId;
                    a.timeline.push({ state: 'RECIPIENT_RECEIVED', atMs: now, clientId });
                    changed = true;
                }
            }
            if (changed) persist();
        }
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

    router.post('/api/dev/companion/alerts/:alertId/ack', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const clientId = String(req.body?.clientId || 'companion-browser').trim().slice(0, 64);
        const alert = state.alerts.find((a) => a.alertId === req.params.alertId && a.ownerUid === ownerUid);
        if (!alert) return res.status(404).json({ error: 'ALERT_NOT_FOUND' });
        const now = Date.now();
        if (!alert.receivedAtMs) {
            alert.receivedAtMs = now;
            alert.recipientClientId = clientId;
            alert.timeline.push({ state: 'RECIPIENT_RECEIVED', atMs: now, clientId });
        }
        alert.status = 'RECIPIENT_ACKNOWLEDGED';
        alert.acknowledgedAtMs = now;
        alert.timeline.push({ state: 'RECIPIENT_ACKNOWLEDGED', atMs: now, clientId });
        persist();
        return res.status(200).json(alert);
    });

    return router;
}

module.exports = { createDevCompanionRouter, COMPANION_PROVIDER_LABEL };
