#!/usr/bin/env node
/**
 * Deterministic cryptographic test-vector generator and self-verifier for TrustLedger V1.
 * Produces trustledger/vectors/trustledger_v1_test_vectors.json using exact byte-for-byte
 * canonical serialization shared with Android's TrustLedgerCanonicalizer.
 */

const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');
const {
    SCHEMA_VERSION,
    GENESIS_HASH,
    VerificationStatus,
    RejectionReason,
    canonicalPayload,
    computeEventHash,
    buildSignedEvent,
    verifyChain,
} = require('../../server/services/trustledger_engine');

function buildVectors() {
    const incidentId = 'inc-tl-vector-001';
    const sessionId = 'sess-tl-vector-001';
    const modelIdentity = 'qwen2.5-1.5b-qlora-v34-r2-dir014';

    const specs = [
        {
            eventId: 'tl-vec-001',
            sequenceNumber: 1,
            eventType: 'CALL_STARTED',
            timestampMs: 1735689600000,
            actor: 'GuardianOrchestrator',
            riskBand: 'UNKNOWN',
            summary: 'Incoming call monitoring session initialized.',
            evidenceRefs: ['call:sess-tl-vector-001'],
        },
        {
            eventId: 'tl-vec-002',
            sequenceNumber: 2,
            eventType: 'TRANSCRIPT_CAPTURED',
            timestampMs: 1735689605000,
            actor: 'WhisperSTT',
            riskBand: 'UNKNOWN',
            summary: 'Caller claims KYC expired and requests OTP [REDACTED_DIGITS] verification.',
            evidenceRefs: ['turn:2', 'asr:whisper-base'],
        },
        {
            eventId: 'tl-vec-003',
            sequenceNumber: 3,
            eventType: 'TOOL_EXECUTED',
            timestampMs: 1735689609000,
            actor: 'InspectUrlTool',
            riskBand: 'HIGH',
            summary: 'inspect_url flagged typo-squatted KYC domain with credential harvest form.',
            evidenceRefs: ['ev-url-1', 'ev-domain-age'],
        },
        {
            eventId: 'tl-vec-004',
            sequenceNumber: 4,
            eventType: 'AI_ASSESSMENT',
            timestampMs: 1735689612000,
            actor: 'QwenGuardianAgent',
            riskBand: 'HIGH',
            summary: 'High-confidence phishing/KYC scam confirmed from URL tool receipt.',
            evidenceRefs: ['ev-url-1', 'turn:2', 'ev-domain-age'],
        },
    ];

    const validChain = [];
    let prevHash = GENESIS_HASH;
    for (const spec of specs) {
        const signed = buildSignedEvent({
            ...spec,
            incidentId,
            sessionId,
            modelIdentity,
            prevHash,
            syncState: 'SYNCED',
            verificationStatus: VerificationStatus.VERIFIED,
        });
        validChain.push({
            canonicalPayload: canonicalPayload(signed),
            event: signed,
        });
        prevHash = signed.eventHash;
    }

    const validEvents = validChain.map((item) => item.event);
    const validReport = verifyChain(validEvents);
    assert.equal(validReport.status, VerificationStatus.VERIFIED);
    assert.equal(validReport.violationCount, 0);

    // Vector 2: Modified event (#2 summary tampered after signing)
    const modifiedEvents = validEvents.map((ev, idx) =>
        idx === 1
            ? { ...ev, summary: 'Routine bank reminder without any urgency or risk.' }
            : { ...ev }
    );
    const modifiedReport = verifyChain(modifiedEvents);
    assert.equal(modifiedReport.status, VerificationStatus.INTEGRITY_VIOLATION);
    assert.ok(
        modifiedReport.violations.some((v) => v.code === RejectionReason.PAYLOAD_HASH_MISMATCH)
    );

    // Vector 3: Missing intermediate event (seq 2 omitted; events 1, 3, 4 present)
    const missingMiddleEvents = validEvents.filter((ev) => ev.sequenceNumber !== 2);
    const missingMiddleReport = verifyChain(missingMiddleEvents);
    assert.equal(missingMiddleReport.status, VerificationStatus.INTEGRITY_VIOLATION);
    assert.ok(
        missingMiddleReport.violations.some((v) => v.code === RejectionReason.SEQUENCE_GAP)
    );

    // Vector 4a: Replayed event (event #1 re-submitted at seq=5 keeping original eventHash)
    const replayedEvent = {
        ...validEvents[0],
        eventId: 'tl-vec-replay-005',
        sequenceNumber: 5,
    };
    const replayedChain = [...validEvents, replayedEvent];
    const replayedReport = verifyChain(replayedChain);
    assert.equal(replayedReport.status, VerificationStatus.INTEGRITY_VIOLATION);
    assert.ok(
        replayedReport.violations.some((v) => v.code === RejectionReason.REPLAYED_EVENT_HASH)
    );

    // Recompute check on ev-1..ev-4
    for (const item of validChain) {
        assert.equal(computeEventHash(item.event), item.event.eventHash);
    }

    return {
        schemaVersion: SCHEMA_VERSION,
        genesisHash: GENESIS_HASH,
        ownerAccountValid: 'user-alpha-001',
        unauthorizedAccount: 'user-mallory-002',
        canonicalFormat:
            'v1|prevHash|incidentId|sessionId|sequenceNumber|eventType|timestampMs|actor|modelIdentity|riskBand|summary|sortedEvidenceRefsCsv',
        vectors: {
            vector_1_valid_4_event_chain: {
                description: 'Clean 4-event SHA-256 hash chain from genesis through AI_ASSESSMENT.',
                expectedStatus: VerificationStatus.VERIFIED,
                expectedRootHash: validEvents[validEvents.length - 1].eventHash,
                canonicalPayloads: validChain.map((c) => ({
                    sequenceNumber: c.event.sequenceNumber,
                    eventId: c.event.eventId,
                    canonicalPayload: c.canonicalPayload,
                    eventHash: c.event.eventHash,
                })),
                events: validEvents,
            },
            vector_2_modified_event: {
                description: 'Event sequenceNumber=2 summary altered after signing without updating eventHash.',
                expectedStatus: VerificationStatus.INTEGRITY_VIOLATION,
                expectedViolationCodes: [RejectionReason.PAYLOAD_HASH_MISMATCH],
                events: modifiedEvents,
            },
            vector_3_missing_intermediate_event: {
                description: 'Sequence gap caused by deleting sequenceNumber=2 (events 1, 3, 4 submitted).',
                expectedStatus: VerificationStatus.INTEGRITY_VIOLATION,
                expectedViolationCodes: [
                    RejectionReason.SEQUENCE_GAP,
                    RejectionReason.BROKEN_PREV_HASH,
                ],
                events: missingMiddleEvents,
            },
            vector_4_unauthorized_or_replayed_event: {
                description: 'Replay attack (event #1 replayed at sequenceNumber=5) and unauthorized cross-user submission.',
                replaySubVector: {
                    expectedStatus: VerificationStatus.INTEGRITY_VIOLATION,
                    expectedViolationCodes: [
                        RejectionReason.REPLAYED_EVENT_HASH,
                        RejectionReason.BROKEN_PREV_HASH,
                        RejectionReason.PAYLOAD_HASH_MISMATCH,
                    ],
                    events: replayedChain,
                },
                unauthorizedSubmissionSubVector: {
                    incidentOwnerUid: 'user-alpha-001',
                    attackerUid: 'user-mallory-002',
                    expectedHttpStatus: 403,
                    expectedError: RejectionReason.UNAUTHORIZED_INCIDENT_OWNER,
                    targetIncidentId: incidentId,
                    events: [replayedEvent],
                },
            },
        },
    };
}

if (require.main === module) {
    const vectors = buildVectors();
    const outPath = path.join(__dirname, 'trustledger_v1_test_vectors.json');
    fs.writeFileSync(outPath, `${JSON.stringify(vectors, null, 2)}\n`, 'utf8');
    console.log(
        JSON.stringify(
            {
                ok: true,
                outPath,
                rootHash: vectors.vectors.vector_1_valid_4_event_chain.expectedRootHash,
                vectorKeys: Object.keys(vectors.vectors),
            },
            null,
            2
        )
    );
}

module.exports = { buildVectors };
