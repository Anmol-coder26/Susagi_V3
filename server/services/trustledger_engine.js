const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SCHEMA_VERSION = 'trustledger-v1';
const PROVIDER_LABEL = 'SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1';
const GENESIS_HASH = '0'.repeat(64);
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const MAX_BATCH_SIZE = 200;
const MAX_SUMMARY_LENGTH = 220;

const ALLOWED_EVENT_TYPES = new Set([
    'CALL_STARTED',
    'TRANSCRIPT_CAPTURED',
    'AI_ASSESSMENT',
    'TOOL_EXECUTED',
    'WARNING_PRESENTED',
    'ACTION_AUTHORIZED',
    'ACTION_EXECUTED',
    'NOTIFICATION_DISPATCHED',
    'CALL_ENDED',
]);

const ALLOWED_RISK_BANDS = new Set([
    'HIGH',
    'LOW',
    'UNKNOWN',
    'MEDIUM',
    'CRITICAL',
]);

const VerificationStatus = Object.freeze({
    VERIFIED: 'VERIFIED',
    PENDING_VERIFICATION: 'PENDING_VERIFICATION',
    PENDING_SYNC: 'PENDING_SYNC',
    INTEGRITY_VIOLATION: 'INTEGRITY_VIOLATION',
    UNAVAILABLE: 'UNAVAILABLE',
});

const RejectionReason = Object.freeze({
    INVALID_EVENT_SCHEMA: 'INVALID_EVENT_SCHEMA',
    UNAUTHORIZED_INCIDENT_OWNER: 'UNAUTHORIZED_INCIDENT_OWNER',
    SEQUENCE_GAP: 'SEQUENCE_GAP',
    DUPLICATE_SEQUENCE: 'DUPLICATE_SEQUENCE',
    CONFLICTING_EVENT_ID_REPLAY: 'CONFLICTING_EVENT_ID_REPLAY',
    REPLAYED_EVENT_HASH: 'REPLAYED_EVENT_HASH',
    BROKEN_PREV_HASH: 'BROKEN_PREV_HASH',
    PAYLOAD_HASH_MISMATCH: 'PAYLOAD_HASH_MISMATCH',
    CHAIN_HALTED_AFTER_PRIOR_VIOLATION: 'CHAIN_HALTED_AFTER_PRIOR_VIOLATION',
});

function sanitizeSummary(raw, maxLen = MAX_SUMMARY_LENGTH) {
    const trimmed = String(raw ?? '').trim();
    const redacted = trimmed.replace(/\b\d{4,12}\b/g, '[REDACTED_DIGITS]');
    return redacted.replace(/\n/g, ' ').slice(0, maxLen);
}

function compareUtf16(a, b) {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

function canonicalPayload(event) {
    const refs = Array.isArray(event?.evidenceRefs)
        ? [...event.evidenceRefs].map((r) => String(r)).sort(compareUtf16).join(',')
        : '';
    return [
        'v1',
        String(event.prevHash ?? ''),
        String(event.incidentId ?? ''),
        String(event.sessionId ?? ''),
        String(event.sequenceNumber ?? ''),
        String(event.eventType ?? ''),
        String(event.timestampMs ?? ''),
        String(event.actor ?? ''),
        String(event.modelIdentity ?? ''),
        String(event.riskBand ?? 'UNKNOWN'),
        String(event.summary ?? ''),
        refs,
    ].join('|');
}

function computeEventHash(event) {
    const payload = canonicalPayload(event);
    return crypto.createHash('sha256').update(Buffer.from(payload, 'utf8')).digest('hex');
}

function constantTimeEqualsHex(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    if (a.length !== b.length || a.length === 0) return false;
    const bufA = Buffer.from(a, 'utf8');
    const bufB = Buffer.from(b, 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function buildSignedEvent({
    eventId,
    incidentId,
    sessionId,
    sequenceNumber,
    eventType,
    timestampMs,
    actor,
    modelIdentity = '',
    riskBand = 'UNKNOWN',
    summary,
    sanitize = false,
    evidenceRefs = [],
    prevHash = GENESIS_HASH,
    syncState = 'PENDING_SYNC',
    verificationStatus = VerificationStatus.PENDING_VERIFICATION,
    isDemoRecord = false,
}) {
    const normalizedSummary = sanitize ? sanitizeSummary(summary) : String(summary ?? '');
    const normalizedRefs = [...(evidenceRefs || [])].map((r) => String(r));
    const draft = {
        eventId: eventId || `tl-${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
        incidentId,
        sessionId,
        sequenceNumber,
        eventType,
        timestampMs,
        actor,
        modelIdentity,
        riskBand,
        summary: normalizedSummary,
        evidenceRefs: normalizedRefs,
        prevHash,
        syncState,
        verificationStatus,
        isDemoRecord: Boolean(isDemoRecord),
    };
    return {
        ...draft,
        eventHash: computeEventHash(draft),
    };
}

function validateEventStructure(ev) {
    const errors = [];
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
        return { valid: false, errors: ['Event must be a non-null JSON object'] };
    }
    const nonEmptyStr = (field, maxLen = 256) => {
        const val = ev[field];
        if (typeof val !== 'string' || !val.trim()) {
            errors.push(`${field} must be a non-empty string`);
        } else if (val.length > maxLen) {
            errors.push(`${field} exceeds max length ${maxLen}`);
        }
    };
    nonEmptyStr('eventId', 128);
    nonEmptyStr('incidentId', 128);
    nonEmptyStr('sessionId', 128);
    nonEmptyStr('actor', 128);

    if (!Number.isInteger(ev.sequenceNumber) || ev.sequenceNumber < 1) {
        errors.push('sequenceNumber must be an integer >= 1');
    }
    if (typeof ev.eventType !== 'string' || !ALLOWED_EVENT_TYPES.has(ev.eventType)) {
        errors.push(`eventType must be one of: ${Array.from(ALLOWED_EVENT_TYPES).join(', ')}`);
    }
    if (!Number.isInteger(ev.timestampMs) || ev.timestampMs < 0) {
        errors.push('timestampMs must be a non-negative integer');
    }
    if (typeof ev.modelIdentity !== 'string' || ev.modelIdentity.length > 256) {
        errors.push('modelIdentity must be a string (<= 256 chars)');
    }
    if (typeof ev.riskBand !== 'string' || !ALLOWED_RISK_BANDS.has(ev.riskBand)) {
        errors.push(`riskBand must be one of: ${Array.from(ALLOWED_RISK_BANDS).join(', ')}`);
    }
    if (typeof ev.summary !== 'string' || ev.summary.length > MAX_SUMMARY_LENGTH) {
        errors.push(`summary must be a string (<= ${MAX_SUMMARY_LENGTH} chars)`);
    }
    if (!Array.isArray(ev.evidenceRefs) || ev.evidenceRefs.some((r) => typeof r !== 'string' || !r || r.length > 256)) {
        errors.push('evidenceRefs must be an array of non-empty strings (<= 256 chars each)');
    }
    if (typeof ev.prevHash !== 'string' || !SHA256_HEX_REGEX.test(ev.prevHash)) {
        errors.push('prevHash must be a 64-char lowercase SHA-256 hex digest');
    }
    if (typeof ev.eventHash !== 'string' || !SHA256_HEX_REGEX.test(ev.eventHash)) {
        errors.push('eventHash must be a 64-char lowercase SHA-256 hex digest');
    }
    return { valid: errors.length === 0, errors };
}

function normalizeStoredEvent(ev) {
    return {
        eventId: ev.eventId,
        incidentId: ev.incidentId,
        sessionId: ev.sessionId,
        sequenceNumber: ev.sequenceNumber,
        eventType: ev.eventType,
        timestampMs: ev.timestampMs,
        actor: ev.actor,
        modelIdentity: ev.modelIdentity ?? '',
        riskBand: ev.riskBand ?? 'UNKNOWN',
        summary: ev.summary ?? '',
        evidenceRefs: Array.isArray(ev.evidenceRefs) ? ev.evidenceRefs.map(String) : [],
        prevHash: ev.prevHash,
        eventHash: ev.eventHash,
        syncState: 'SYNCED',
        verificationStatus: VerificationStatus.VERIFIED,
        isDemoRecord: Boolean(ev.isDemoRecord),
    };
}

function verifyChain(events) {
    if (!Array.isArray(events) || events.length === 0) {
        return {
            schemaVersion: SCHEMA_VERSION,
            incidentId: '',
            status: VerificationStatus.UNAVAILABLE,
            checkedEvents: 0,
            violationCount: 0,
            violations: [],
            rootHash: GENESIS_HASH,
            expectedNextSequence: 1,
            expectedPrevHash: GENESIS_HASH,
            summary: 'No ledger events recorded for verification.',
        };
    }

    const ordered = [...events].sort((a, b) => (a.sequenceNumber ?? 0) - (b.sequenceNumber ?? 0));
    const incidentId = String(ordered[0].incidentId || '');
    const violations = [];
    const seenEventIds = new Set();
    const seenEventHashes = new Set();

    let expectedSeq = 1;
    let expectedPrevHash = GENESIS_HASH;
    let lastValidRootHash = GENESIS_HASH;

    for (const ev of ordered) {
        const struct = validateEventStructure(ev);
        if (!struct.valid) {
            violations.push({
                code: RejectionReason.INVALID_EVENT_SCHEMA,
                sequenceNumber: ev?.sequenceNumber ?? -1,
                eventId: String(ev?.eventId ?? ''),
                reason: `Invalid event schema: ${struct.errors.join('; ')}`,
                expectedHash: expectedPrevHash,
                actualHash: String(ev?.eventHash ?? ''),
            });
            continue;
        }

        if (ev.incidentId !== incidentId) {
            violations.push({
                code: RejectionReason.INVALID_EVENT_SCHEMA,
                sequenceNumber: ev.sequenceNumber,
                eventId: ev.eventId,
                reason: `Mixed incidentId '${ev.incidentId}' inside incident '${incidentId}' chain`,
                expectedHash: expectedPrevHash,
                actualHash: ev.eventHash,
            });
            continue;
        }

        let seqOkay = true;
        if (ev.sequenceNumber < expectedSeq) {
            seqOkay = false;
            violations.push({
                code: RejectionReason.DUPLICATE_SEQUENCE,
                sequenceNumber: ev.sequenceNumber,
                eventId: ev.eventId,
                reason: `Duplicate or out-of-order sequence number at seq=${ev.sequenceNumber} (expected >= ${expectedSeq})`,
                expectedHash: expectedPrevHash,
                actualHash: ev.eventHash,
            });
        } else if (ev.sequenceNumber > expectedSeq) {
            violations.push({
                code: RejectionReason.SEQUENCE_GAP,
                sequenceNumber: ev.sequenceNumber,
                eventId: ev.eventId,
                reason: `Sequence gap at seq=${ev.sequenceNumber} (expected seq=${expectedSeq}, missing intermediate event)`,
                expectedHash: expectedPrevHash,
                actualHash: ev.eventHash,
            });
        }

        if (seenEventIds.has(ev.eventId)) {
            violations.push({
                code: RejectionReason.CONFLICTING_EVENT_ID_REPLAY,
                sequenceNumber: ev.sequenceNumber,
                eventId: ev.eventId,
                reason: `Duplicate eventId '${ev.eventId}' replayed in incident '${incidentId}'`,
                expectedHash: expectedPrevHash,
                actualHash: ev.eventHash,
            });
        }

        if (seenEventHashes.has(ev.eventHash)) {
            violations.push({
                code: RejectionReason.REPLAYED_EVENT_HASH,
                sequenceNumber: ev.sequenceNumber,
                eventId: ev.eventId,
                reason: `Replayed eventHash detected at seq=${ev.sequenceNumber}`,
                expectedHash: expectedPrevHash,
                actualHash: ev.eventHash,
            });
        }

        if (ev.prevHash !== expectedPrevHash) {
            violations.push({
                code: RejectionReason.BROKEN_PREV_HASH,
                sequenceNumber: ev.sequenceNumber,
                eventId: ev.eventId,
                reason: `Broken prevHash chain link at seq=${ev.sequenceNumber}`,
                expectedHash: expectedPrevHash,
                actualHash: ev.prevHash,
            });
        }

        const recomputed = computeEventHash(ev);
        if (!constantTimeEqualsHex(ev.eventHash, recomputed)) {
            violations.push({
                code: RejectionReason.PAYLOAD_HASH_MISMATCH,
                sequenceNumber: ev.sequenceNumber,
                eventId: ev.eventId,
                reason: `Payload hash mismatch at seq=${ev.sequenceNumber} (modified or corrupted event)`,
                expectedHash: recomputed,
                actualHash: ev.eventHash,
            });
        }

        seenEventIds.add(ev.eventId);
        seenEventHashes.add(ev.eventHash);
        if (seqOkay) {
            expectedSeq = ev.sequenceNumber + 1;
            expectedPrevHash = ev.eventHash;
            lastValidRootHash = ev.eventHash;
        }
    }

    const status = violations.length > 0
        ? VerificationStatus.INTEGRITY_VIOLATION
        : VerificationStatus.VERIFIED;

    const summary = status === VerificationStatus.VERIFIED
        ? `All ${ordered.length} hash-chained events verified cleanly.`
        : `${violations.length} cryptographic integrity violation(s) detected.`;

    return {
        schemaVersion: SCHEMA_VERSION,
        incidentId,
        status,
        checkedEvents: ordered.length,
        violationCount: violations.length,
        violations,
        rootHash: ordered[ordered.length - 1].eventHash || lastValidRootHash,
        expectedNextSequence: expectedSeq,
        expectedPrevHash,
        summary,
    };
}

class TrustLedgerEngine {
    constructor({
        storePath,
        checkpointSecret,
        previousCheckpointSecrets = [],
        providerLabel = PROVIDER_LABEL,
        isProductionBackend = true,
    } = {}) {
        this.storePath = storePath || path.join(__dirname, '..', '.data', 'trustledger_store.json');
        const configuredSecret = typeof checkpointSecret === 'string' ? checkpointSecret.trim() : '';
        this.checkpointKeyMode = configuredSecret ? 'CONFIGURED_HMAC_SECRET' : 'EPHEMERAL_DEV_SECRET';
        this.checkpointSecret = configuredSecret || crypto.randomBytes(32).toString('hex');
        const rawPrev = Array.isArray(previousCheckpointSecrets)
            ? previousCheckpointSecrets
            : String(previousCheckpointSecrets || '').split(',');
        this.previousCheckpointSecrets = rawPrev
            .map((s) => String(s || '').trim())
            .filter((s) => s.length > 0 && s !== this.checkpointSecret);
        this.checkpointKeyId = `k-${crypto.createHash('sha256').update(this.checkpointSecret).digest('hex').slice(0, 8)}`;
        this.providerLabel = providerLabel;
        this.isProductionBackend = Boolean(isProductionBackend);
        this.lockChain = Promise.resolve();
        this.state = {
            schemaVersion: SCHEMA_VERSION,
            incidents: {},
        };
        this._loadFromDisk();
    }

    withLock(fn) {
        const next = this.lockChain.then(fn, fn);
        this.lockChain = next.catch(() => {});
        return next;
    }

    _loadFromDisk() {
        try {
            if (!fs.existsSync(this.storePath)) return;
            const raw = fs.readFileSync(this.storePath, 'utf8');
            if (!raw.trim()) return;
            const parsed = JSON.parse(raw);
            if (parsed && typeof parsed === 'object' && parsed.incidents && typeof parsed.incidents === 'object') {
                this.state = {
                    schemaVersion: SCHEMA_VERSION,
                    incidents: parsed.incidents,
                };
            }
        } catch (err) {
            throw new Error(`Failed to load TrustLedger store at ${this.storePath}: ${err.message}`);
        }
    }

    _persistToDisk() {
        const dir = path.dirname(this.storePath);
        fs.mkdirSync(dir, { recursive: true });
        const tmpPath = `${this.storePath}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), 'utf8');
        fs.renameSync(tmpPath, this.storePath);
    }

    _canonicalCheckpointPayload(ckpt) {
        return [
            'tl-ckpt-v1',
            String(ckpt.checkpointId),
            String(ckpt.incidentId),
            String(ckpt.lastSequenceNumber),
            String(ckpt.rootHash),
            String(ckpt.verifiedAtMs),
            String(ckpt.providerLabel),
        ].join('|');
    }

    _signCheckpoint(ckpt, secret = this.checkpointSecret) {
        const payload = this._canonicalCheckpointPayload(ckpt);
        return crypto
            .createHmac('sha256', secret)
            .update(Buffer.from(payload, 'utf8'))
            .digest('hex');
    }

    verifyCheckpointSignature(checkpoint) {
        if (!checkpoint || typeof checkpoint !== 'object') {
            return { valid: false, reason: 'Checkpoint payload missing' };
        }
        if (typeof checkpoint.checkpointSignature !== 'string' || !SHA256_HEX_REGEX.test(checkpoint.checkpointSignature)) {
            return { valid: false, reason: 'Missing or invalid HMAC-SHA256 checkpointSignature' };
        }
        const expected = this._signCheckpoint(checkpoint, this.checkpointSecret);
        if (constantTimeEqualsHex(expected, checkpoint.checkpointSignature)) {
            return {
                valid: true,
                verifiedByPreviousKey: false,
                keyId: this.checkpointKeyId,
                reason: 'Checkpoint HMAC-SHA256 signature verified',
            };
        }
        for (const prevSecret of this.previousCheckpointSecrets) {
            const prevExpected = this._signCheckpoint(checkpoint, prevSecret);
            if (constantTimeEqualsHex(prevExpected, checkpoint.checkpointSignature)) {
                const prevKeyId = `k-${crypto.createHash('sha256').update(prevSecret).digest('hex').slice(0, 8)}`;
                return {
                    valid: true,
                    verifiedByPreviousKey: true,
                    keyId: prevKeyId,
                    reason: 'Checkpoint HMAC-SHA256 signature verified with retained rotated key',
                };
            }
        }
        return { valid: false, verifiedByPreviousKey: false, reason: 'Checkpoint HMAC-SHA256 signature mismatch' };
    }

    _buildCheckpoint(incidentId, lastSequenceNumber, rootHash, nowMs = Date.now()) {
        const checkpoint = {
            schemaVersion: SCHEMA_VERSION,
            checkpointId: `tl-ckpt-${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`,
            incidentId,
            lastSequenceNumber,
            rootHash,
            verifiedAtMs: nowMs,
            providerLabel: this.providerLabel,
            isProductionBackend: this.isProductionBackend,
            signatureAlgorithm: 'HMAC-SHA256',
            checkpointKeyMode: this.checkpointKeyMode,
            checkpointKeyId: this.checkpointKeyId,
        };
        checkpoint.checkpointSignature = this._signCheckpoint(checkpoint);
        return checkpoint;
    }

    _ensureIncident(incidentId, ownerUid, nowMs) {
        if (!this.state.incidents[incidentId]) {
            this.state.incidents[incidentId] = {
                incidentId,
                ownerUid,
                createdAtMs: nowMs,
                updatedAtMs: nowMs,
                events: [],
                checkpoints: [],
            };
        }
        return this.state.incidents[incidentId];
    }

    _incidentSyncState(record) {
        const events = record?.events || [];
        const count = events.length;
        const tail = count > 0 ? events[count - 1] : null;
        return {
            incidentId: record.incidentId,
            persistedEventCount: count,
            expectedNextSequence: tail ? tail.sequenceNumber + 1 : 1,
            expectedPrevHash: tail ? tail.eventHash : GENESIS_HASH,
            rootHash: tail ? tail.eventHash : GENESIS_HASH,
            lastUpdatedMs: record.updatedAtMs,
        };
    }

    async submitBatch({ ownerUid, events, nowMs = Date.now() }) {
        if (!ownerUid || typeof ownerUid !== 'string' || !ownerUid.trim()) {
            return {
                httpStatus: 401,
                acceptedIds: [],
                rejectedIds: [],
                duplicateIds: [],
                rejectedReasons: {},
                checkpoint: null,
                incidentSyncStates: {},
                providerLabel: this.providerLabel,
                isProductionBackend: this.isProductionBackend,
                schemaVersion: SCHEMA_VERSION,
                error: 'UNAUTHORIZED',
            };
        }
        if (!Array.isArray(events)) {
            return {
                httpStatus: 400,
                acceptedIds: [],
                rejectedIds: [],
                duplicateIds: [],
                rejectedReasons: {},
                checkpoint: null,
                incidentSyncStates: {},
                providerLabel: this.providerLabel,
                isProductionBackend: this.isProductionBackend,
                schemaVersion: SCHEMA_VERSION,
                error: 'EVENTS_ARRAY_REQUIRED',
            };
        }
        if (events.length > MAX_BATCH_SIZE) {
            return {
                httpStatus: 400,
                acceptedIds: [],
                rejectedIds: [],
                duplicateIds: [],
                rejectedReasons: {},
                checkpoint: null,
                incidentSyncStates: {},
                providerLabel: this.providerLabel,
                isProductionBackend: this.isProductionBackend,
                schemaVersion: SCHEMA_VERSION,
                error: `BATCH_LIMIT_EXCEEDED_MAX_${MAX_BATCH_SIZE}`,
            };
        }
        if (events.length === 0) {
            return {
                httpStatus: 200,
                acceptedIds: [],
                rejectedIds: [],
                duplicateIds: [],
                rejectedReasons: {},
                checkpoint: null,
                incidentSyncStates: {},
                providerLabel: this.providerLabel,
                isProductionBackend: this.isProductionBackend,
                schemaVersion: SCHEMA_VERSION,
                error: null,
            };
        }

        return this.withLock(async () => {
            // Ownership check across all referenced incidents before committing any state.
            const touchedIncidentIds = new Set();
            for (const ev of events) {
                if (ev && typeof ev.incidentId === 'string' && ev.incidentId.trim()) {
                    touchedIncidentIds.add(ev.incidentId);
                }
            }
            for (const incId of touchedIncidentIds) {
                const existing = this.state.incidents[incId];
                if (existing && existing.ownerUid !== ownerUid) {
                    return {
                        httpStatus: 403,
                        acceptedIds: [],
                        rejectedIds: events.map((e, idx) => String(e?.eventId || `invalid-${idx}`)),
                        duplicateIds: [],
                        rejectedReasons: Object.fromEntries(
                            events.map((e, idx) => [
                                String(e?.eventId || `invalid-${idx}`),
                                `${RejectionReason.UNAUTHORIZED_INCIDENT_OWNER}: incident '${incId}' is bound to another account`,
                            ])
                        ),
                        checkpoint: null,
                        incidentSyncStates: {},
                        providerLabel: this.providerLabel,
                        isProductionBackend: this.isProductionBackend,
                        schemaVersion: SCHEMA_VERSION,
                        error: RejectionReason.UNAUTHORIZED_INCIDENT_OWNER,
                    };
                }
            }

            const acceptedIds = [];
            const rejectedIds = [];
            const duplicateIds = [];
            const rejectedReasons = {};
            const incidentSyncStates = {};
            let latestCheckpoint = null;
            let stateChanged = false;
            let sawOnlySchemaErrors = true;
            let primaryErrorCode = null;

            const grouped = new Map();
            const ungroupedMalformed = [];

            events.forEach((ev, idx) => {
                const struct = validateEventStructure(ev);
                if (!struct.valid) {
                    const fallbackId = String(ev?.eventId || `malformed-${idx}`);
                    ungroupedMalformed.push({ fallbackId, errors: struct.errors });
                    return;
                }
                sawOnlySchemaErrors = false;
                if (!grouped.has(ev.incidentId)) {
                    grouped.set(ev.incidentId, []);
                }
                grouped.get(ev.incidentId).push(ev);
            });

            for (const { fallbackId, errors } of ungroupedMalformed) {
                rejectedIds.push(fallbackId);
                rejectedReasons[fallbackId] = `${RejectionReason.INVALID_EVENT_SCHEMA}: ${errors.join('; ')}`;
                primaryErrorCode = primaryErrorCode || RejectionReason.INVALID_EVENT_SCHEMA;
            }

            for (const [incidentId, groupEvents] of grouped.entries()) {
                const record = this._ensureIncident(incidentId, ownerUid, nowMs);
                const ordered = [...groupEvents].sort((a, b) => a.sequenceNumber - b.sequenceNumber);

                // Build lookups for committed chain
                const committedById = new Map();
                const committedBySeq = new Map();
                const committedHashes = new Set();
                for (const committed of record.events) {
                    committedById.set(committed.eventId, committed);
                    committedBySeq.set(committed.sequenceNumber, committed);
                    committedHashes.add(committed.eventHash);
                }

                let expectedSeq = record.events.length > 0
                    ? record.events[record.events.length - 1].sequenceNumber + 1
                    : 1;
                let expectedPrevHash = record.events.length > 0
                    ? record.events[record.events.length - 1].eventHash
                    : GENESIS_HASH;
                let incidentNewCount = 0;
                let chainHaltedReason = null;

                for (const ev of ordered) {
                    // Check exact idempotent retry of previously persisted event
                    const prevById = committedById.get(ev.eventId);
                    if (prevById) {
                        if (
                            prevById.sequenceNumber === ev.sequenceNumber &&
                            prevById.prevHash === ev.prevHash &&
                            constantTimeEqualsHex(prevById.eventHash, ev.eventHash) &&
                            canonicalPayload(prevById) === canonicalPayload(ev)
                        ) {
                            acceptedIds.push(ev.eventId);
                            duplicateIds.push(ev.eventId);
                            continue;
                        }
                        const msg = `${RejectionReason.CONFLICTING_EVENT_ID_REPLAY}: eventId '${ev.eventId}' already committed with different content or sequence`;
                        rejectedIds.push(ev.eventId);
                        rejectedReasons[ev.eventId] = msg;
                        primaryErrorCode = primaryErrorCode || RejectionReason.CONFLICTING_EVENT_ID_REPLAY;
                        chainHaltedReason = chainHaltedReason || RejectionReason.CONFLICTING_EVENT_ID_REPLAY;
                        continue;
                    }

                    if (chainHaltedReason) {
                        rejectedIds.push(ev.eventId);
                        rejectedReasons[ev.eventId] = `${RejectionReason.CHAIN_HALTED_AFTER_PRIOR_VIOLATION}: preceding event rejected (${chainHaltedReason})`;
                        continue;
                    }

                    if (committedHashes.has(ev.eventHash)) {
                        const msg = `${RejectionReason.REPLAYED_EVENT_HASH}: eventHash '${ev.eventHash}' already exists in incident ledger`;
                        rejectedIds.push(ev.eventId);
                        rejectedReasons[ev.eventId] = msg;
                        primaryErrorCode = primaryErrorCode || RejectionReason.REPLAYED_EVENT_HASH;
                        chainHaltedReason = RejectionReason.REPLAYED_EVENT_HASH;
                        continue;
                    }

                    if (ev.sequenceNumber < expectedSeq) {
                        const existingAtSeq = committedBySeq.get(ev.sequenceNumber);
                        const msg = existingAtSeq
                            ? `${RejectionReason.DUPLICATE_SEQUENCE}: sequence ${ev.sequenceNumber} already occupied by '${existingAtSeq.eventId}'`
                            : `${RejectionReason.DUPLICATE_SEQUENCE}: expected sequence ${expectedSeq}, got ${ev.sequenceNumber}`;
                        rejectedIds.push(ev.eventId);
                        rejectedReasons[ev.eventId] = msg;
                        primaryErrorCode = primaryErrorCode || RejectionReason.DUPLICATE_SEQUENCE;
                        chainHaltedReason = RejectionReason.DUPLICATE_SEQUENCE;
                        continue;
                    }

                    if (ev.sequenceNumber > expectedSeq) {
                        const msg = `${RejectionReason.SEQUENCE_GAP}: expected sequence ${expectedSeq}, got ${ev.sequenceNumber} (missing intermediate event)`;
                        rejectedIds.push(ev.eventId);
                        rejectedReasons[ev.eventId] = msg;
                        primaryErrorCode = primaryErrorCode || RejectionReason.SEQUENCE_GAP;
                        chainHaltedReason = RejectionReason.SEQUENCE_GAP;
                        continue;
                    }

                    if (!constantTimeEqualsHex(ev.prevHash, expectedPrevHash)) {
                        const msg = `${RejectionReason.BROKEN_PREV_HASH}: expected prevHash '${expectedPrevHash}', got '${ev.prevHash}' at seq=${ev.sequenceNumber}`;
                        rejectedIds.push(ev.eventId);
                        rejectedReasons[ev.eventId] = msg;
                        primaryErrorCode = primaryErrorCode || RejectionReason.BROKEN_PREV_HASH;
                        chainHaltedReason = RejectionReason.BROKEN_PREV_HASH;
                        continue;
                    }

                    const recomputedHash = computeEventHash(ev);
                    if (!constantTimeEqualsHex(ev.eventHash, recomputedHash)) {
                        const msg = `${RejectionReason.PAYLOAD_HASH_MISMATCH}: computed '${recomputedHash}' != claimed '${ev.eventHash}' at seq=${ev.sequenceNumber}`;
                        rejectedIds.push(ev.eventId);
                        rejectedReasons[ev.eventId] = msg;
                        primaryErrorCode = primaryErrorCode || RejectionReason.PAYLOAD_HASH_MISMATCH;
                        chainHaltedReason = RejectionReason.PAYLOAD_HASH_MISMATCH;
                        continue;
                    }

                    const stored = normalizeStoredEvent(ev);
                    record.events.push(stored);
                    record.updatedAtMs = nowMs;
                    committedById.set(stored.eventId, stored);
                    committedBySeq.set(stored.sequenceNumber, stored);
                    committedHashes.add(stored.eventHash);
                    expectedSeq = stored.sequenceNumber + 1;
                    expectedPrevHash = stored.eventHash;
                    acceptedIds.push(stored.eventId);
                    incidentNewCount += 1;
                    stateChanged = true;
                }

                if (record.events.length > 0) {
                    if (incidentNewCount > 0 || record.checkpoints.length === 0) {
                        const tail = record.events[record.events.length - 1];
                        const ckpt = this._buildCheckpoint(incidentId, tail.sequenceNumber, tail.eventHash, nowMs);
                        record.checkpoints.push(ckpt);
                        if (record.checkpoints.length > 32) {
                            record.checkpoints = record.checkpoints.slice(-32);
                        }
                        stateChanged = true;
                        latestCheckpoint = ckpt;
                    } else {
                        latestCheckpoint = record.checkpoints[record.checkpoints.length - 1];
                    }
                } else {
                    // Clean up empty phantom incident created solely by malformed first event so ownership isn't poisoned
                    if (this.state.incidents[incidentId] && this.state.incidents[incidentId].events.length === 0) {
                        delete this.state.incidents[incidentId];
                    }
                }

                incidentSyncStates[incidentId] = this.state.incidents[incidentId]
                    ? this._incidentSyncState(this.state.incidents[incidentId])
                    : {
                        incidentId,
                        persistedEventCount: 0,
                        expectedNextSequence: 1,
                        expectedPrevHash: GENESIS_HASH,
                        rootHash: GENESIS_HASH,
                        lastUpdatedMs: nowMs,
                    };
            }

            if (stateChanged) {
                this._persistToDisk();
            }

            let httpStatus = 200;
            if (rejectedIds.length > 0) {
                if (acceptedIds.length > 0) {
                    httpStatus = 207;
                } else {
                    httpStatus = sawOnlySchemaErrors ? 400 : 409;
                }
            }

            return {
                httpStatus,
                schemaVersion: SCHEMA_VERSION,
                acceptedIds,
                rejectedIds,
                duplicateIds,
                rejectedReasons,
                checkpoint: latestCheckpoint,
                incidentSyncStates,
                providerLabel: this.providerLabel,
                isProductionBackend: this.isProductionBackend,
                error: primaryErrorCode,
            };
        });
    }

    getIncidentLedger({ ownerUid, incidentId }) {
        const record = this.state.incidents[incidentId];
        if (!record) {
            return { found: false, httpStatus: 404, error: 'INCIDENT_NOT_FOUND' };
        }
        if (record.ownerUid !== ownerUid) {
            return { found: true, authorized: false, httpStatus: 403, error: RejectionReason.UNAUTHORIZED_INCIDENT_OWNER };
        }
        const verification = verifyChain(record.events);
        const latestCheckpoint = record.checkpoints.length > 0
            ? record.checkpoints[record.checkpoints.length - 1]
            : null;
        return {
            found: true,
            authorized: true,
            httpStatus: 200,
            schemaVersion: SCHEMA_VERSION,
            incidentId: record.incidentId,
            ownerUid: record.ownerUid,
            events: record.events,
            verification,
            checkpoint: latestCheckpoint,
            syncState: this._incidentSyncState(record),
            providerLabel: this.providerLabel,
            isProductionBackend: this.isProductionBackend,
        };
    }

    getLatestCheckpoint({ ownerUid, incidentId }) {
        const record = this.state.incidents[incidentId];
        if (!record) {
            return { found: false, httpStatus: 404, error: 'CHECKPOINT_NOT_FOUND' };
        }
        if (record.ownerUid !== ownerUid) {
            return { found: true, authorized: false, httpStatus: 403, error: RejectionReason.UNAUTHORIZED_INCIDENT_OWNER };
        }
        const latest = record.checkpoints.length > 0
            ? record.checkpoints[record.checkpoints.length - 1]
            : null;
        if (!latest) {
            return { found: false, httpStatus: 404, error: 'CHECKPOINT_NOT_FOUND' };
        }
        return {
            found: true,
            authorized: true,
            httpStatus: 200,
            checkpoint: latest,
        };
    }

    getSyncStatus({ ownerUid, incidentId }) {
        const record = this.state.incidents[incidentId];
        if (!record) {
            return {
                httpStatus: 200,
                schemaVersion: SCHEMA_VERSION,
                exists: false,
                incidentId,
                persistedEventCount: 0,
                expectedNextSequence: 1,
                expectedPrevHash: GENESIS_HASH,
                rootHash: GENESIS_HASH,
                latestCheckpoint: null,
                providerLabel: this.providerLabel,
                isProductionBackend: this.isProductionBackend,
            };
        }
        if (record.ownerUid !== ownerUid) {
            return { httpStatus: 403, error: RejectionReason.UNAUTHORIZED_INCIDENT_OWNER };
        }
        const sync = this._incidentSyncState(record);
        return {
            httpStatus: 200,
            schemaVersion: SCHEMA_VERSION,
            exists: true,
            ...sync,
            latestCheckpoint: record.checkpoints.length > 0
                ? record.checkpoints[record.checkpoints.length - 1]
                : null,
            providerLabel: this.providerLabel,
            isProductionBackend: this.isProductionBackend,
        };
    }

    verifySubmittedOrStored({ ownerUid, incidentId, events, checkpoint }) {
        let targetEvents = events;
        let storedRecord = null;
        if (!Array.isArray(targetEvents)) {
            if (!incidentId || typeof incidentId !== 'string') {
                return {
                    httpStatus: 400,
                    error: 'INCIDENT_ID_OR_EVENTS_REQUIRED',
                };
            }
            storedRecord = this.state.incidents[incidentId];
            if (!storedRecord) {
                return {
                    httpStatus: 404,
                    error: 'INCIDENT_NOT_FOUND',
                };
            }
            if (storedRecord.ownerUid !== ownerUid) {
                return {
                    httpStatus: 403,
                    error: RejectionReason.UNAUTHORIZED_INCIDENT_OWNER,
                };
            }
            targetEvents = storedRecord.events;
        }

        const report = verifyChain(targetEvents);
        let checkpointVerification = null;
        const targetCheckpoint = checkpoint || (
            storedRecord && storedRecord.checkpoints.length > 0
                ? storedRecord.checkpoints[storedRecord.checkpoints.length - 1]
                : null
        );
        if (targetCheckpoint) {
            const sigCheck = this.verifyCheckpointSignature(targetCheckpoint);
            const rootMatches = targetCheckpoint.rootHash === report.rootHash
                && targetCheckpoint.lastSequenceNumber === report.checkedEvents;
            checkpointVerification = {
                ...sigCheck,
                matchesChainRoot: rootMatches,
                validCombined: sigCheck.valid && rootMatches && report.status === VerificationStatus.VERIFIED,
            };
        }

        return {
            httpStatus: 200,
            ...report,
            checkpointVerification,
            providerLabel: this.providerLabel,
            isProductionBackend: this.isProductionBackend,
        };
    }
}

module.exports = {
    SCHEMA_VERSION,
    PROVIDER_LABEL,
    GENESIS_HASH,
    ALLOWED_EVENT_TYPES,
    ALLOWED_RISK_BANDS,
    VerificationStatus,
    RejectionReason,
    sanitizeSummary,
    canonicalPayload,
    computeEventHash,
    buildSignedEvent,
    validateEventStructure,
    verifyChain,
    TrustLedgerEngine,
};
