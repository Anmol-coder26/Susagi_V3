const express = require('express');
const {
    SCHEMA_VERSION,
    PROVIDER_LABEL,
    GENESIS_HASH,
    ALLOWED_EVENT_TYPES,
    TrustLedgerEngine,
} = require('../services/trustledger_engine');

function createTrustLedgerRouter(options = {}) {
    const engine = options.engine || new TrustLedgerEngine({
        storePath: options.storePath,
        checkpointSecret: options.checkpointSecret,
        previousCheckpointSecrets: options.previousCheckpointSecrets,
    });
    const authVerifier = options.authVerifier || ((_req, res, _next) => {
        return res.status(401).json({ error: 'UNAUTHORIZED', message: 'Authentication middleware required' });
    });

    const router = express.Router();

    router.get('/api/trustledger/spec', (_req, res) => {
        return res.json({
            schemaVersion: SCHEMA_VERSION,
            providerLabel: engine.providerLabel || PROVIDER_LABEL,
            isProductionBackend: engine.isProductionBackend,
            genesisHash: GENESIS_HASH,
            hashAlgorithm: 'SHA-256',
            checkpointSignatureAlgorithm: 'HMAC-SHA256',
            checkpointKeyMode: engine.checkpointKeyMode,
            checkpointKeyId: engine.checkpointKeyId || '',
            previousKeyCount: Array.isArray(engine.previousCheckpointSecrets) ? engine.previousCheckpointSecrets.length : 0,
            canonicalFormat: 'v1|prevHash|incidentId|sessionId|sequenceNumber|eventType|timestampMs|actor|modelIdentity|riskBand|summary|sortedEvidenceRefsCsv',
            allowedEventTypes: Array.from(ALLOWED_EVENT_TYPES),
            endpoints: {
                spec: 'GET /api/trustledger/spec',
                uploadBatch: 'POST /api/trustledger/events/batch',
                latestCheckpoint: 'GET /api/trustledger/incidents/:incidentId/checkpoint',
                incidentLedger: 'GET /api/trustledger/incidents/:incidentId',
                syncStatus: 'GET /api/trustledger/sync/status/:incidentId',
                verify: 'POST /api/trustledger/verify',
            },
        });
    });

    router.post('/api/trustledger/events/batch', authVerifier, async (req, res) => {
        try {
            const ownerUid = String(req.user?.uid || '').trim();
            const result = await engine.submitBatch({
                ownerUid,
                events: req.body?.events,
            });
            const { httpStatus, ...payload } = result;
            return res.status(httpStatus || 200).json(payload);
        } catch (err) {
            return res.status(500).json({
                schemaVersion: SCHEMA_VERSION,
                acceptedIds: [],
                rejectedIds: [],
                checkpoint: null,
                providerLabel: engine.providerLabel,
                isProductionBackend: engine.isProductionBackend,
                error: err.message,
            });
        }
    });

    router.get('/api/trustledger/incidents/:incidentId/checkpoint', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const result = engine.getLatestCheckpoint({
            ownerUid,
            incidentId: req.params.incidentId,
        });
        if (!result.found) {
            return res.status(404).json({ error: result.error });
        }
        if (!result.authorized) {
            return res.status(403).json({ error: result.error });
        }
        return res.status(200).json(result.checkpoint);
    });

    router.get('/api/trustledger/incidents/:incidentId', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const result = engine.getIncidentLedger({
            ownerUid,
            incidentId: req.params.incidentId,
        });
        if (!result.found) {
            return res.status(404).json({ error: result.error });
        }
        if (!result.authorized) {
            return res.status(403).json({ error: result.error });
        }
        const { found: _f, authorized: _a, httpStatus: _s, ...payload } = result;
        return res.status(200).json(payload);
    });

    router.get('/api/trustledger/sync/status/:incidentId', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const result = engine.getSyncStatus({
            ownerUid,
            incidentId: req.params.incidentId,
        });
        const { httpStatus, ...payload } = result;
        return res.status(httpStatus || 200).json(payload);
    });

    router.post('/api/trustledger/verify', authVerifier, (req, res) => {
        const ownerUid = String(req.user?.uid || '').trim();
        const result = engine.verifySubmittedOrStored({
            ownerUid,
            incidentId: req.body?.incidentId,
            events: req.body?.events,
            checkpoint: req.body?.checkpoint,
        });
        const { httpStatus, ...payload } = result;
        return res.status(httpStatus || 200).json(payload);
    });

    return { router, engine };
}

function mountTrustLedgerRoutes(app, options = {}) {
    const { router, engine } = createTrustLedgerRouter(options);
    app.use(router);
    return engine;
}

module.exports = {
    createTrustLedgerRouter,
    mountTrustLedgerRoutes,
};
