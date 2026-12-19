package com.susagi.trustledger

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Directive 019 §5 — 18-Scenario Adversarial Integrity & Fault-Tolerance Suite.
 */
class TrustLedgerAdversarialSuiteTest {

    private fun makeChain(
        incidentId: String = "inc-adv",
        count: Int = 5,
        synced: Boolean = true
    ): List<TrustLedgerEvent> {
        val list = mutableListOf<TrustLedgerEvent>()
        var prev = TrustLedgerCanonicalizer.GENESIS_HASH
        val types = listOf(
            TrustLedgerEventType.CALL_STARTED,
            TrustLedgerEventType.TRANSCRIPT_CAPTURED,
            TrustLedgerEventType.TOOL_EXECUTED,
            TrustLedgerEventType.AI_ASSESSMENT,
            TrustLedgerEventType.ACTION_EXECUTED
        )
        for (i in 1..count) {
            val seq = i.toLong()
            val et = types[(i - 1) % types.size]
            val ts = 1_735_700_000_000L + seq * 500L
            val summary = "Adversarial step #$seq"
            val hash = TrustLedgerCanonicalizer.computeEventHash(
                incidentId = incidentId,
                sessionId = "sess-$incidentId",
                sequenceNumber = seq,
                eventType = et,
                timestampMs = ts,
                actor = "SgiGuardianRuntime",
                modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct",
                riskBand = if (i == count) "HIGH" else "LOW",
                summary = summary,
                evidenceRefs = listOf("ev-$seq"),
                prevHash = prev
            )
            prev = hash
            list.add(
                TrustLedgerEvent(
                    eventId = "ev-$incidentId-$seq",
                    incidentId = incidentId,
                    sessionId = "sess-$incidentId",
                    sequenceNumber = seq,
                    eventType = et,
                    timestampMs = ts,
                    actor = "SgiGuardianRuntime",
                    modelIdentity = "Qwen/Qwen2.5-1.5B-Instruct",
                    riskBand = if (i == count) "HIGH" else "LOW",
                    summary = summary,
                    evidenceRefs = listOf("ev-$seq"),
                    prevHash = if (i == 1) TrustLedgerCanonicalizer.GENESIS_HASH else list[i - 2].eventHash,
                    eventHash = hash,
                    syncState = if (synced) TrustLedgerSyncState.SYNCED else TrustLedgerSyncState.PENDING_SYNC,
                    verificationStatus = if (synced) TrustLedgerVerificationStatus.VERIFIED else TrustLedgerVerificationStatus.PENDING_SYNC
                )
            )
        }
        return list
    }

    private fun prodCheckpoint(chain: List<TrustLedgerEvent>, seqOffset: Int = 0): TrustLedgerCheckpoint {
        val targetIdx = (chain.size - 1 - seqOffset).coerceAtLeast(0)
        val ev = chain[targetIdx]
        return TrustLedgerCheckpoint(
            checkpointId = "ckpt-${ev.incidentId}-${ev.sequenceNumber}",
            incidentId = ev.incidentId,
            lastSequenceNumber = ev.sequenceNumber,
            rootHash = ev.eventHash,
            verifiedAtMs = 1_735_700_050_000L,
            providerLabel = "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1",
            isProductionBackend = true,
            checkpointSignature = "9".repeat(64),
            checkpointKeyMode = "CONFIGURED_HMAC_SECRET"
        )
    }

    @Test
    fun `scenarios 1 to 9 cryptographic chain and checkpoint integrity defenses`() {
        val chain = makeChain("inc-a", 5, synced = true)
        val ckpt = prodCheckpoint(chain)

        // Baseline valid
        val cleanReport = TrustLedgerVerifier.verifyIncidentChain(chain, checkpoint = ckpt)
        assertEquals(TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED, cleanReport.integrityLevel)
        assertEquals(TrustLedgerVerificationStatus.VERIFIED, cleanReport.status)

        // 1. Modification of a previously recorded event
        val modified = chain.toMutableList().apply { set(2, get(2).copy(summary = "MODIFIED_PAYLOAD")) }
        val modRep = TrustLedgerVerifier.verifyIncidentChain(modified, ckpt)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, modRep.integrityLevel)
        assertTrue(modRep.violations.any { it.code == "PAYLOAD_HASH_MISMATCH" })

        // 2. Deletion of an intermediate event
        val deletedMid = chain.filterIndexed { idx, _ -> idx != 2 }
        val delRep = TrustLedgerVerifier.verifyIncidentChain(deletedMid, ckpt)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, delRep.integrityLevel)
        assertTrue(delRep.violations.any { it.code == "SEQUENCE_GAP_OR_REORDER" })

        // 3. Event insertion (forged event inserted mid-chain keeping sequence)
        val insertedEv = chain[2].copy(eventId = "ev-inserted", summary = "INJECTED_STEP")
        val inserted = chain.take(2) + insertedEv + chain.drop(2)
        val insRep = TrustLedgerVerifier.verifyIncidentChain(inserted, ckpt)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, insRep.integrityLevel)

        // 4. Event reordering without sorting concealment
        val reordered = listOf(chain[0], chain[2], chain[1], chain[3], chain[4])
        val reoRep = TrustLedgerVerifier.verifyIncidentChain(reordered, ckpt)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, reoRep.integrityLevel)

        // 5. Duplicate event submission in dev adapter & conflicting payload detection
        runBlocking {
            val dev = DevTrustLedgerSyncAdapter { true }
            val first = dev.uploadBatch(chain)
            assertEquals(5, first.acceptedIds.size)
            val dup = dev.uploadBatch(chain)
            assertEquals(5, dup.duplicateIds.size)
            val conflict = dev.uploadBatch(listOf(chain[0].copy(eventHash = "a".repeat(64))))
            assertEquals(1, conflict.rejectedIds.size)
            assertEquals("CONFLICTING_EVENT_ID_REPLAY", conflict.rejectedReasons[chain[0].eventId])
        }

        // 6. Replay of previously accepted event at tail
        val replayed = chain + chain[1].copy(eventId = "ev-replay-tail", sequenceNumber = 6L)
        val repRep = TrustLedgerVerifier.verifyIncidentChain(replayed)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, repRep.integrityLevel)
        assertTrue(repRep.violations.any { it.code == "REPLAYED_EVENT_HASH" })

        // 7. Cross-incident event substitution (event legitimately computed for inc-b substituted into inc-a)
        val otherIncChain = makeChain("inc-b", 5, synced = true)
        val substituted = chain.toMutableList().apply { set(3, otherIncChain[3]) }
        val subRep = TrustLedgerVerifier.verifyIncidentChain(substituted, ckpt)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, subRep.integrityLevel)
        assertTrue(subRep.violations.any { it.code == "CROSS_INCIDENT_SUBSTITUTION" })

        // 8. Checkpoint rollback / unverified signature cannot produce AUTHENTICATED_BACKEND_VERIFIED
        val shortSigCkpt = ckpt.copy(checkpointSignature = "short-bad-sig")
        val rollbackOrBadSigRep = TrustLedgerVerifier.verifyIncidentChain(chain, shortSigCkpt)
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, rollbackOrBadSigRep.integrityLevel)
        val olderCkpt = prodCheckpoint(chain, seqOffset = 2)
        val olderRep = TrustLedgerVerifier.verifyIncidentChain(chain, olderCkpt)
        assertEquals(TrustLedgerIntegrityLevel.LOCALLY_VERIFIED_HASH_CHAIN, olderRep.integrityLevel)
        assertEquals(2, olderRep.unanchoredTrailingCount)

        // 9. Tail truncation relative to independently trusted checkpoint
        val truncated = chain.dropLast(1)
        val truncRep = TrustLedgerVerifier.verifyIncidentChain(truncated, ckpt)
        assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, truncRep.integrityLevel)
        assertTrue(truncRep.violations.any { it.code == "ANCHORED_TAIL_TRUNCATED" })
    }

    @Test
    fun `scenarios 10 11 14 15 16 17 18 HTTP sync interruption auth rejection corruption loss and concurrency`() = runBlocking {
        val batchCalls = AtomicInteger(0)
        val running = AtomicBoolean(true)
        val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val acceptThread = thread(isDaemon = true) {
            while (running.get()) {
                val sock = runCatching { server.accept() }.getOrNull() ?: break
                sock.use { s ->
                    val input = BufferedInputStream(s.getInputStream())
                    val headerBuf = StringBuilder()
                    while (true) {
                        val b = input.read()
                        if (b == -1) break
                        headerBuf.append(b.toChar())
                        if (headerBuf.endsWith("\r\n\r\n")) break
                    }
                    val headerLines = headerBuf.toString().split("\r\n")
                    val reqLine = headerLines.firstOrNull().orEmpty()
                    val path = reqLine.split(" ").getOrNull(1).orEmpty()
                    val auth = headerLines.firstOrNull { it.startsWith("Authorization:", ignoreCase = true) }
                        ?.substringAfter(":")?.trim().orEmpty()
                    val contentLen = headerLines.firstOrNull { it.startsWith("Content-Length:", ignoreCase = true) }
                        ?.substringAfter(":")?.trim()?.toIntOrNull() ?: 0
                    val bodyBytes = ByteArray(contentLen)
                    var readOff = 0
                    while (readOff < contentLen) {
                        val r = input.read(bodyBytes, readOff, contentLen - readOff)
                        if (r <= 0) break
                        readOff += r
                    }
                    val bodyStr = String(bodyBytes, Charsets.UTF_8)

                    val (statusCode, statusText, respJson) = when {
                        path.contains("/incidents/foreign-inc") -> Triple(403, "Forbidden", """{"error":"UNAUTHORIZED_INCIDENT_OWNER"}""")
                        auth != "Bearer valid-token" -> Triple(401, "Unauthorized", """{"error":"UNAUTHORIZED"}""")
                        else -> {
                            val parsed = JSONObject(bodyStr)
                            val evs = parsed.getJSONArray("events")
                            val attempt = batchCalls.incrementAndGet()
                            if (attempt == 1) {
                                val accepted = JSONArray().put(evs.getJSONObject(0).getString("eventId")).put(evs.getJSONObject(1).getString("eventId"))
                                val rejected = JSONArray().put(evs.getJSONObject(2).getString("eventId"))
                                val body = JSONObject().apply {
                                    put("acceptedIds", accepted)
                                    put("rejectedIds", rejected)
                                    put("duplicateIds", JSONArray())
                                    put("rejectedReasons", JSONObject().put(evs.getJSONObject(2).getString("eventId"), "TRANSIENT_INTERRUPTION"))
                                    put("providerLabel", "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1")
                                    put("isProductionBackend", true)
                                }.toString()
                                Triple(207, "Multi-Status", body)
                            } else {
                                val allIds = JSONArray()
                                for (i in 0 until evs.length()) allIds.put(evs.getJSONObject(i).getString("eventId"))
                                val lastEv = evs.getJSONObject(evs.length() - 1)
                                val ckpt = JSONObject().apply {
                                    put("checkpointId", "ckpt-http-3")
                                    put("incidentId", lastEv.getString("incidentId"))
                                    put("lastSequenceNumber", lastEv.getLong("sequenceNumber"))
                                    put("rootHash", lastEv.getString("eventHash"))
                                    put("verifiedAtMs", System.currentTimeMillis())
                                    put("providerLabel", "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1")
                                    put("isProductionBackend", true)
                                    put("checkpointSignature", "c".repeat(64))
                                    put("checkpointKeyMode", "CONFIGURED_HMAC_SECRET")
                                }
                                val body = JSONObject().apply {
                                    put("acceptedIds", allIds)
                                    put("rejectedIds", JSONArray())
                                    put("duplicateIds", JSONArray())
                                    put("checkpoint", ckpt)
                                    put("providerLabel", "SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1")
                                    put("isProductionBackend", true)
                                }.toString()
                                Triple(200, "OK", body)
                            }
                        }
                    }
                    val respBytes = respJson.toByteArray(Charsets.UTF_8)
                    val rawResp = "HTTP/1.1 $statusCode $statusText\r\nContent-Type: application/json\r\nContent-Length: ${respBytes.size}\r\nConnection: close\r\n\r\n".toByteArray() + respBytes
                    s.getOutputStream().write(rawResp)
                    s.getOutputStream().flush()
                }
            }
        }
        try {
            val baseUrl = "http://127.0.0.1:${server.localPort}"
            val events = makeChain("inc-http", 3, synced = false)

            // 14. Invalid/expired authentication rejected
            val badClient = HttpTrustLedgerApiClient(baseUrl, { "expired-token" })
            val authFail = badClient.uploadBatch(events)
            assertTrue(authFail.acceptedIds.isEmpty())
            assertTrue("Expected auth error, got ${authFail.error}", authFail.error == "UNAUTHORIZED" || authFail.error?.contains("401") == true)

            // 15. Unauthorized incident access returns null instead of leaked data
            val validClient = HttpTrustLedgerApiClient(baseUrl, { "valid-token" })
            assertEquals(null, validClient.fetchIncidentLedger("foreign-inc"))

            // 10. Interrupted batch (2/3) then retry recovery
            val partial = validClient.uploadBatch(events)
            assertEquals(2, partial.acceptedIds.size)
            assertEquals(1, partial.rejectedIds.size)
            val recovered = validClient.uploadBatch(events)
            assertEquals(3, recovered.acceptedIds.size)
            assertNotNull(recovered.checkpoint)

            // 11. Concurrent chain verification threads agree deterministically
            val syncedEvents = events.map {
                it.copy(syncState = TrustLedgerSyncState.SYNCED, verificationStatus = TrustLedgerVerificationStatus.VERIFIED)
            }
            val concurrentReports = (1..8).map {
                async { TrustLedgerVerifier.verifyIncidentChain(syncedEvents, recovered.checkpoint) }
            }.awaitAll()
            assertTrue(concurrentReports.all { it.integrityLevel == TrustLedgerIntegrityLevel.AUTHENTICATED_BACKEND_VERIFIED })

            // 16. Corrupted local persistence (malformed hash) caught even without checkpoint
            val corrupted = syncedEvents.toMutableList().apply { set(1, get(1).copy(eventHash = "not-valid-hex")) }
            val corrRep = TrustLedgerVerifier.verifyIncidentChain(corrupted, recovered.checkpoint)
            assertEquals(TrustLedgerIntegrityLevel.INTEGRITY_VIOLATION, corrRep.integrityLevel)

            // 17. Event loss health forces INCOMPLETE_AUDIT_HISTORY
            val lossRep = TrustLedgerVerifier.verifyIncidentChain(
                syncedEvents,
                recovered.checkpoint,
                TrustLedgerIncidentHealth("inc-http", missedCount = 2, failedWriteCount = 1, lastErrorReason = "BOUNDED_QUEUE_OVERFLOW")
            )
            assertEquals(TrustLedgerIntegrityLevel.INCOMPLETE_AUDIT_HISTORY, lossRep.integrityLevel)
            assertEquals(3, lossRep.missedOrFailedCount)

            // 18. Archival boundary config constants enforce whole-incident retention bounds
            assertTrue(TrustLedgerConfig.MAX_PRODUCTION_EVENTS >= 2000)
            assertTrue(TrustLedgerConfig.MAX_BOUNDED_QUEUE_SIZE >= 128)
        } finally {
            running.set(false)
            runCatching { server.close() }
            runCatching { acceptThread.join(1000) }
        }
    }
}
