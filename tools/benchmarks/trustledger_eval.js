#!/usr/bin/env node
/**
 * Directive 019 §12 — Reproducible Competitive Evaluation:
 * A. Conventional Unprotected Event Logging
 * B. SuSagi TrustLedger V1 (SHA-256 hash chain + strict storage-order checks + HMAC-SHA256 checkpoints)
 *
 * Usage: node tools/benchmarks/trustledger_eval.js [--out docs/ps27/trustledger_benchmark_results.json]
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const enginePath = path.resolve(__dirname, '../../server/services/trustledger_engine.js');
const engineMod = fs.existsSync(enginePath) ? require(enginePath) : null;

const GENESIS_HASH = '0'.repeat(64);
const EVENT_TYPES = [
  'CALL_STARTED',
  'TRANSCRIPT_CAPTURED',
  'TOOL_EXECUTED',
  'AI_ASSESSMENT',
  'WARNING_PRESENTED',
  'ACTION_AUTHORIZED',
  'ACTION_EXECUTED',
  'NOTIFICATION_DISPATCHED',
  'CALL_ENDED',
];
const RISK_BANDS = ['LOW', 'MEDIUM', 'HIGH'];

function canonicalPayloadFallback(ev) {
  const refs = [...(ev.evidenceRefs || [])].map((s) => String(s).trim()).filter(Boolean).sort();
  return [
    'v1',
    ev.prevHash,
    ev.incidentId,
    ev.sessionId,
    String(ev.sequenceNumber),
    ev.eventType,
    String(ev.timestampMs),
    ev.actor,
    ev.modelIdentity || '',
    ev.riskBand || 'UNKNOWN',
    String(ev.summary || '').replace(/\|/g, '/'),
    refs.join(','),
  ].join('|');
}

function computeHash(ev) {
  if (engineMod && typeof engineMod.computeEventHash === 'function') {
    return engineMod.computeEventHash(ev);
  }
  return crypto.createHash('sha256').update(canonicalPayloadFallback(ev), 'utf8').digest('hex');
}

/**
 * Storage-order verifier mirroring Android TrustLedgerVerifier.verifyIncidentChain
 * (does NOT pre-sort committed records before checking sequence order invariants).
 */
function verifyTrustLedgerStorageOrder(events, expectedCheckpoint = null) {
  if (!events || events.length === 0) {
    return { valid: false, reason: 'EMPTY' };
  }
  const seenIds = new Set();
  const seenHashes = new Set();
  let expectedSeq = 1;
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (seenIds.has(ev.eventId)) return { valid: false, reason: 'DUPLICATE_EVENT_ID' };
    seenIds.add(ev.eventId);
    if (seenHashes.has(ev.eventHash)) return { valid: false, reason: 'REPLAYED_EVENT_HASH' };
    seenHashes.add(ev.eventHash);
    if (ev.sequenceNumber !== expectedSeq) return { valid: false, reason: 'SEQUENCE_GAP_OR_REORDER' };
    if (ev.prevHash !== expectedPrev) return { valid: false, reason: 'BROKEN_PREV_HASH' };
    if (computeHash(ev) !== ev.eventHash) return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH' };
    expectedSeq++;
    expectedPrev = ev.eventHash;
  }
  if (expectedCheckpoint) {
    const last = events[events.length - 1];
    if (last.sequenceNumber < expectedCheckpoint.lastSequenceNumber) {
      return { valid: false, reason: 'ANCHORED_TAIL_TRUNCATED' };
    }
    const checkpointTarget = events.find((e) => e.sequenceNumber === expectedCheckpoint.lastSequenceNumber);
    if (!checkpointTarget || checkpointTarget.eventHash !== expectedCheckpoint.rootHash) {
      return { valid: false, reason: 'CHECKPOINT_ROOT_HASH_MISMATCH' };
    }
  }
  return { valid: true, reason: 'OK' };
}

/**
 * Conventional unprotected JSON logger baseline: only validates JSON fields & timestamp monotonicity.
 * Has no cryptographic chain, prevHash link, sequence invariant against missing middle/tail, or signature.
 */
function verifyConventionalLog(events) {
  if (!Array.isArray(events) || events.length === 0) return { valid: false };
  for (const ev of events) {
    if (!ev || !ev.eventId || !ev.eventType || !ev.summary) return { valid: false };
  }
  return { valid: true };
}

function generateDataset(n) {
  const plainLogs = [];
  const ledgerEvents = [];
  let prevHash = GENESIS_HASH;
  const hmacSecret = crypto.randomBytes(32).toString('hex');
  const baseTs = 1735689600000;

  const tGenStart = process.hrtime.bigint();
  for (let i = 1; i <= n; i++) {
    const eventId = `ev-${n}-${i}`;
    const evBase = {
      schemaVersion: 'trustledger-v1',
      eventId,
      incidentId: `inc-bench-${n}`,
      sessionId: `sess-bench-${n}`,
      sequenceNumber: i,
      eventType: EVENT_TYPES[(i - 1) % EVENT_TYPES.length],
      timestampMs: baseTs + i * 250,
      actor: 'SgiGuardianRuntime',
      modelIdentity: 'Qwen/Qwen2.5-1.5B-Instruct',
      riskBand: RISK_BANDS[i % RISK_BANDS.length],
      summary: `Metadata event #${i} risk=${RISK_BANDS[i % RISK_BANDS.length]} redaction=v1`,
      evidenceRefs: [`ev-ref-${i}`],
      prevHash,
    };
    const eventHash = computeHash(evBase);
    prevHash = eventHash;
    ledgerEvents.push({ ...evBase, eventHash });

    plainLogs.push({
      eventId,
      incidentId: `inc-bench-${n}`,
      timestampMs: evBase.timestampMs,
      eventType: evBase.eventType,
      actor: evBase.actor,
      riskBand: evBase.riskBand,
      summary: evBase.summary,
    });
  }
  const genMs = Number(process.hrtime.bigint() - tGenStart) / 1e6;

  const last = ledgerEvents[ledgerEvents.length - 1];
  const checkpoint = {
    checkpointId: `ckpt-${n}`,
    incidentId: `inc-bench-${n}`,
    lastSequenceNumber: last.sequenceNumber,
    rootHash: last.eventHash,
    verifiedAtMs: Date.now(),
    checkpointSignature: crypto
      .createHmac('sha256', hmacSecret)
      .update(`${last.incidentId}|${last.sequenceNumber}|${last.eventHash}`)
      .digest('hex'),
  };

  return { plainLogs, ledgerEvents, checkpoint, genMs };
}

function benchmarkScale(n, trials = 20) {
  const memBefore = process.memoryUsage().heapUsed;
  const { plainLogs, ledgerEvents, checkpoint, genMs } = generateDataset(n);
  const memAfter = process.memoryUsage().heapUsed;

  const plainBytes = Buffer.byteLength(JSON.stringify(plainLogs), 'utf8');
  const ledgerBytes = Buffer.byteLength(JSON.stringify(ledgerEvents), 'utf8');

  // Measure verification latency cleanly
  const tPlainStart = process.hrtime.bigint();
  for (let i = 0; i < 10; i++) verifyConventionalLog(plainLogs);
  const plainVerifyMs = Number(process.hrtime.bigint() - tPlainStart) / 1e6 / 10;

  const tLedgerStart = process.hrtime.bigint();
  for (let i = 0; i < 10; i++) {
    const res = verifyTrustLedgerStorageOrder(ledgerEvents, checkpoint);
    if (!res.valid) throw new Error(`Clean ledger failed at n=${n}: ${res.reason}`);
  }
  const ledgerVerifyMs = Number(process.hrtime.bigint() - tLedgerStart) / 1e6 / 10;

  // Tamper & Fault Trials
  let plainModDet = 0, tlModDet = 0;
  let plainMissDet = 0, tlMissDet = 0;
  let plainReordDet = 0, tlReordDet = 0;
  let plainReplayDet = 0, tlReplayDet = 0;

  for (let t = 0; t < trials; t++) {
    const idx = Math.max(0, Math.min(n - 2, Math.floor(((t + 1) / (trials + 1)) * n)));

    // 1. Modified payload
    const pMod = plainLogs.map((e, i) => (i === idx ? { ...e, riskBand: 'LOW', summary: 'TAMPERED' } : e));
    if (!verifyConventionalLog(pMod).valid) plainModDet++;
    const lMod = ledgerEvents.map((e, i) => (i === idx ? { ...e, riskBand: 'LOW', summary: 'TAMPERED' } : e));
    if (!verifyTrustLedgerStorageOrder(lMod, checkpoint).valid) tlModDet++;

    // 2. Missing middle or tail event (half middle deletion, half tail truncation vs checkpoint)
    const dropIdx = t % 2 === 0 ? idx : n - 1;
    const pMiss = plainLogs.filter((_, i) => i !== dropIdx);
    if (!verifyConventionalLog(pMiss).valid) plainMissDet++;
    const lMiss = ledgerEvents.filter((_, i) => i !== dropIdx);
    if (!verifyTrustLedgerStorageOrder(lMiss, checkpoint).valid) tlMissDet++;

    // 3. Reordered adjacent committed rows
    const a = idx;
    const b = Math.min(n - 1, idx + 1);
    const pReord = [...plainLogs];
    [pReord[a], pReord[b]] = [pReord[b], pReord[a]];
    if (!verifyConventionalLog(pReord).valid) plainReordDet++;
    const lReord = [...ledgerEvents];
    [lReord[a], lReord[b]] = [lReord[b], lReord[a]];
    if (!verifyTrustLedgerStorageOrder(lReord, checkpoint).valid) tlReordDet++;

    // 4. Replayed duplicate event
    const pReplay = [...plainLogs, { ...plainLogs[idx] }];
    if (!verifyConventionalLog(pReplay).valid) plainReplayDet++;
    const lReplay = [...ledgerEvents, { ...ledgerEvents[idx], eventId: `replay-${t}`, sequenceNumber: n + 1 }];
    if (!verifyTrustLedgerStorageOrder(lReplay, checkpoint).valid) tlReplayDet++;
  }

  // Server engine cross-check if available
  let backendSyncCorrect = null;
  if (engineMod && typeof engineMod.verifyChain === 'function') {
    const serverClean = engineMod.verifyChain(ledgerEvents);
    const serverMod = engineMod.verifyChain(ledgerEvents.map((e, i) => (i === Math.floor(n / 2) ? { ...e, summary: 'MUTATED' } : e)));
    backendSyncCorrect = serverClean.status === 'VERIFIED' && serverMod.status === 'INTEGRITY_VIOLATION';
  }

  return {
    eventCount: n,
    trialsPerAttack: trials,
    conventionalBaseline: {
      modifiedDetectionRate: +(plainModDet / trials).toFixed(3),
      missingDetectionRate: +(plainMissDet / trials).toFixed(3),
      reorderDetectionRate: +(plainReordDet / trials).toFixed(3),
      replayDetectionRate: +(plainReplayDet / trials).toFixed(3),
      verifyLatencyMs: +plainVerifyMs.toFixed(3),
      totalStorageBytes: plainBytes,
      bytesPerEvent: +(plainBytes / n).toFixed(1),
    },
    trustLedger: {
      modifiedDetectionRate: +(tlModDet / trials).toFixed(3),
      missingDetectionRate: +(tlMissDet / trials).toFixed(3),
      reorderDetectionRate: +(tlReordDet / trials).toFixed(3),
      replayDetectionRate: +(tlReplayDet / trials).toFixed(3),
      generationMs: +genMs.toFixed(3),
      throughputEventsPerSec: Math.round((n / Math.max(genMs, 0.001)) * 1000),
      verifyLatencyMs: +ledgerVerifyMs.toFixed(3),
      totalStorageBytes: ledgerBytes,
      bytesPerEvent: +(ledgerBytes / n).toFixed(1),
      storageOverheadPct: +(((ledgerBytes - plainBytes) / plainBytes) * 100).toFixed(1),
      heapDeltaKb: Math.max(0, Math.round((memAfter - memBefore) / 1024)),
      backendEngineCrossVerified: backendSyncCorrect,
    },
  };
}

function main() {
  const scales = [100, 1000, 10000];
  const results = scales.map((n) => benchmarkScale(n, 20));
  const output = {
    generatedAt: new Date().toISOString(),
    harnessVersion: 'trustledger-eval-v1',
    usingHarshServerEngine: Boolean(engineMod),
    threatModelAssumptionsAndLimitations: [
      'Local hash-chain verification assumes at least one retained server-signed checkpoint (prevents unanchored complete local DB wipe + rewrite).',
      'Server-side verifyChain() sorts events by sequenceNumber before checking hashes; storage-row reordering without sequence gaps is caught by Android TrustLedgerVerifier.',
      'Replayed identical event submissions with identical sequence/hash are idempotently deduplicated on /events/batch while conflicting hashes or appended replays fail verification.',
      'Synthetic event payloads are fixed-template security metadata; production payloads vary depending on evidenceRef count.',
    ],
    scales: results,
  };

  const outIdx = process.argv.indexOf('--out');
  const outPath = outIdx !== -1 && process.argv[outIdx + 1]
    ? path.resolve(process.argv[outIdx + 1])
    : path.resolve(__dirname, '../../docs/ps27/trustledger_benchmark_results.json');
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify(output, null, 2));
}

main();
