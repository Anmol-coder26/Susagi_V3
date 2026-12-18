package com.susagi.trustledger

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONArray
import java.util.UUID

/**
 * Isolated persistent SQLite store for SuSagi TrustLedger (`trustledger_v1.db`).
 *
 * Strictly separated from `guardian_db` and `sgi_runtime_persistence` so existing
 * incident history and calling databases remain untouched. Demo tampering operations
 * operate exclusively on `trustledger_demo_events` (`is_demo = 1`) and can never
 * modify genuine user records (`trustledger_events`).
 */
class TrustLedgerRepository private constructor(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION) {

    companion object {
        private const val DB_NAME = "trustledger_v1.db"
        private const val DB_VERSION = 1
        private const val TABLE_EVENTS = "trustledger_events"
        private const val TABLE_DEMO_EVENTS = "trustledger_demo_events"
        private const val TABLE_CHECKPOINTS = "trustledger_checkpoints"
        const val DEMO_INCIDENT_ID = "demo-incident-ps27"

        @Volatile
        private var INSTANCE: TrustLedgerRepository? = null

        fun getInstance(context: Context): TrustLedgerRepository {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: TrustLedgerRepository(context.applicationContext).also { INSTANCE = it }
            }
        }
    }

    private val dbLock = Any()

    override fun onCreate(db: SQLiteDatabase) {
        val ddlCols = """
            event_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            sequence_number INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL,
            actor TEXT NOT NULL,
            model_identity TEXT NOT NULL,
            risk_band TEXT NOT NULL,
            summary TEXT NOT NULL,
            evidence_refs TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            sync_state TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 0,
            UNIQUE(incident_id, sequence_number)
        """.trimIndent()
        db.execSQL("CREATE TABLE IF NOT EXISTS $TABLE_EVENTS ($ddlCols)")
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_tl_events_inc ON $TABLE_EVENTS(incident_id, sequence_number)")
        db.execSQL("CREATE TABLE IF NOT EXISTS $TABLE_DEMO_EVENTS ($ddlCols)")
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_tl_demo_inc ON $TABLE_DEMO_EVENTS(incident_id, sequence_number)")
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_CHECKPOINTS (
                incident_id TEXT PRIMARY KEY,
                checkpoint_id TEXT NOT NULL,
                last_sequence_number INTEGER NOT NULL,
                root_hash TEXT NOT NULL,
                verified_at_ms INTEGER NOT NULL,
                provider_label TEXT NOT NULL,
                is_production_backend INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Additive future migrations only.
    }

    private fun tableFor(isDemo: Boolean): String = if (isDemo) TABLE_DEMO_EVENTS else TABLE_EVENTS

    fun appendEvent(
        incidentId: String,
        sessionId: String,
        eventType: TrustLedgerEventType,
        actor: String,
        modelIdentity: String,
        riskBand: String,
        summary: String,
        evidenceRefs: List<String> = emptyList(),
        timestampMs: Long = System.currentTimeMillis(),
        eventId: String = "tl-" + UUID.randomUUID().toString().replace("-", "").take(16),
        isDemo: Boolean = false
    ): TrustLedgerEvent? = synchronized(dbLock) {
        val db = writableDatabase
        val table = tableFor(isDemo)

        // Duplicate prevention on explicit eventId
        db.rawQuery("SELECT 1 FROM $table WHERE event_id = ? LIMIT 1", arrayOf(eventId)).use { c ->
            if (c.moveToFirst()) return@synchronized null
        }

        val (prevSeq, prevHash) = db.rawQuery(
            "SELECT sequence_number, event_hash FROM $table WHERE incident_id = ? ORDER BY sequence_number DESC LIMIT 1",
            arrayOf(incidentId)
        ).use { c ->
            if (c.moveToFirst()) c.getLong(0) to c.getString(1) else 0L to TrustLedgerCanonicalizer.GENESIS_HASH
        }

        val nextSeq = prevSeq + 1L
        val cleanSummary = TrustLedgerCanonicalizer.sanitizeSummary(summary)
        val hash = TrustLedgerCanonicalizer.computeEventHash(
            incidentId = incidentId,
            sessionId = sessionId,
            sequenceNumber = nextSeq,
            eventType = eventType,
            timestampMs = timestampMs,
            actor = actor,
            modelIdentity = modelIdentity,
            riskBand = riskBand,
            summary = cleanSummary,
            evidenceRefs = evidenceRefs,
            prevHash = prevHash
        )
        val event = TrustLedgerEvent(
            eventId = eventId,
            incidentId = incidentId,
            sessionId = sessionId,
            sequenceNumber = nextSeq,
            eventType = eventType,
            timestampMs = timestampMs,
            actor = actor,
            modelIdentity = modelIdentity,
            riskBand = riskBand,
            summary = cleanSummary,
            evidenceRefs = evidenceRefs,
            prevHash = prevHash,
            eventHash = hash,
            syncState = TrustLedgerSyncState.PENDING_SYNC,
            verificationStatus = TrustLedgerVerificationStatus.PENDING_SYNC,
            isDemoRecord = isDemo
        )
        db.insertWithOnConflict(table, null, toValues(event), SQLiteDatabase.CONFLICT_IGNORE)
        if (!isDemo) {
            pruneBoundedProductionEventsLocked(db)
        }
        event
    }

    private fun pruneBoundedProductionEventsLocked(db: SQLiteDatabase) {
        val count = db.rawQuery("SELECT COUNT(*) FROM $TABLE_EVENTS", null).use { c ->
            if (c.moveToFirst()) c.getInt(0) else 0
        }
        if (count > TrustLedgerConfig.MAX_PRODUCTION_EVENTS) {
            val excess = count - TrustLedgerConfig.MAX_PRODUCTION_EVENTS
            db.execSQL(
                """
                DELETE FROM $TABLE_EVENTS WHERE event_id IN (
                    SELECT event_id FROM $TABLE_EVENTS
                    WHERE sync_state = 'SYNCED'
                    ORDER BY timestamp_ms ASC LIMIT ?
                )
                """.trimIndent(),
                arrayOf(excess)
            )
        }
    }

    fun getEventsForIncident(incidentId: String, isDemo: Boolean = false): List<TrustLedgerEvent> = synchronized(dbLock) {
        val db = readableDatabase
        val table = tableFor(isDemo)
        val list = mutableListOf<TrustLedgerEvent>()
        db.rawQuery(
            "SELECT * FROM $table WHERE incident_id = ? ORDER BY rowid ASC",
            arrayOf(incidentId)
        ).use { c ->
            while (c.moveToNext()) list.add(fromCursor(c))
        }
        list
    }

    fun getAllEvents(isDemo: Boolean = false): List<TrustLedgerEvent> = synchronized(dbLock) {
        val db = readableDatabase
        val table = tableFor(isDemo)
        val list = mutableListOf<TrustLedgerEvent>()
        db.rawQuery("SELECT * FROM $table ORDER BY timestamp_ms DESC, sequence_number DESC", null).use { c ->
            while (c.moveToNext()) list.add(fromCursor(c))
        }
        list
    }

    fun getPendingSyncEvents(limit: Int = 50): List<TrustLedgerEvent> = synchronized(dbLock) {
        val db = readableDatabase
        val list = mutableListOf<TrustLedgerEvent>()
        db.rawQuery(
            "SELECT * FROM $TABLE_EVENTS WHERE sync_state IN ('PENDING_SYNC', 'FAILED') ORDER BY timestamp_ms ASC, sequence_number ASC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) list.add(fromCursor(c))
        }
        list
    }

    fun markEventsSyncResult(
        eventIds: List<String>,
        syncState: TrustLedgerSyncState,
        verificationStatus: TrustLedgerVerificationStatus,
        isDemo: Boolean = false
    ) = synchronized(dbLock) {
        if (eventIds.isEmpty()) return@synchronized
        val db = writableDatabase
        val table = tableFor(isDemo)
        val cv = ContentValues().apply {
            put("sync_state", syncState.name)
            put("verification_status", verificationStatus.name)
        }
        for (id in eventIds) {
            db.update(table, cv, "event_id = ?", arrayOf(id))
        }
    }

    fun saveCheckpoint(checkpoint: TrustLedgerCheckpoint) = synchronized(dbLock) {
        val cv = ContentValues().apply {
            put("incident_id", checkpoint.incidentId)
            put("checkpoint_id", checkpoint.checkpointId)
            put("last_sequence_number", checkpoint.lastSequenceNumber)
            put("root_hash", checkpoint.rootHash)
            put("verified_at_ms", checkpoint.verifiedAtMs)
            put("provider_label", checkpoint.providerLabel)
            put("is_production_backend", if (checkpoint.isProductionBackend) 1 else 0)
        }
        writableDatabase.insertWithOnConflict(TABLE_CHECKPOINTS, null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getLatestCheckpoint(incidentId: String? = null): TrustLedgerCheckpoint? = synchronized(dbLock) {
        val sql = if (incidentId != null) {
            "SELECT * FROM $TABLE_CHECKPOINTS WHERE incident_id = ? LIMIT 1"
        } else {
            "SELECT * FROM $TABLE_CHECKPOINTS ORDER BY verified_at_ms DESC LIMIT 1"
        }
        val args = if (incidentId != null) arrayOf(incidentId) else null
        readableDatabase.rawQuery(sql, args).use { c ->
            if (!c.moveToFirst()) return@synchronized null
            TrustLedgerCheckpoint(
                checkpointId = c.getString(c.getColumnIndexOrThrow("checkpoint_id")),
                incidentId = c.getString(c.getColumnIndexOrThrow("incident_id")),
                lastSequenceNumber = c.getLong(c.getColumnIndexOrThrow("last_sequence_number")),
                rootHash = c.getString(c.getColumnIndexOrThrow("root_hash")),
                verifiedAtMs = c.getLong(c.getColumnIndexOrThrow("verified_at_ms")),
                providerLabel = c.getString(c.getColumnIndexOrThrow("provider_label")),
                isProductionBackend = c.getInt(c.getColumnIndexOrThrow("is_production_backend")) == 1
            )
        }
    }

    fun listIncidentSummaries(isDemo: Boolean = false): List<TrustLedgerIncidentSummary> = synchronized(dbLock) {
        val events = getAllEvents(isDemo)
        val grouped = events.groupBy { it.incidentId }
        return grouped.entries.map { (incId, evs) ->
            val ordered = evs.sortedBy { it.sequenceNumber }
            val report = TrustLedgerVerifier.verifyIncidentChain(ordered)
            val latest = ordered.last()
            val pending = ordered.count { it.syncState == TrustLedgerSyncState.PENDING_SYNC || it.syncState == TrustLedgerSyncState.FAILED }
            TrustLedgerIncidentSummary(
                incidentId = incId,
                sessionId = latest.sessionId,
                eventCount = ordered.size,
                latestRiskBand = ordered.lastOrNull { it.riskBand != "UNKNOWN" }?.riskBand ?: latest.riskBand,
                latestTimestampMs = ordered.maxOf { it.timestampMs },
                modelIdentity = ordered.lastOrNull { it.modelIdentity.isNotBlank() }?.modelIdentity ?: "Deterministic-Shield",
                verificationStatus = report.status,
                pendingSyncCount = pending,
                violationCount = report.violationCount,
                isDemoRecord = isDemo
            )
        }.sortedByDescending { it.latestTimestampMs }
    }

    fun clearProductionForTests() = synchronized(dbLock) {
        writableDatabase.delete(TABLE_EVENTS, null, null)
        writableDatabase.delete(TABLE_CHECKPOINTS, null, null)
    }

    // =========================================================================
    // ISOLATED DEMO SANDBOX OPERATIONS (NEVER TOUCH PRODUCTION EVENTS)
    // =========================================================================

    fun ensureCleanDemoDataset(baseTs: Long = System.currentTimeMillis()): List<TrustLedgerEvent> = synchronized(dbLock) {
        val db = writableDatabase
        db.delete(TABLE_DEMO_EVENTS, null, null)
        val inc = DEMO_INCIDENT_ID
        val sess = "demo-call-ps27"
        val items = listOf(
            Triple(TrustLedgerEventType.CALL_STARTED, "LOW", "Demo isolated call started on virtual relay"),
            Triple(TrustLedgerEventType.TRANSCRIPT_CAPTURED, "LOW", "Synthetic caller claims enforcement verification"),
            Triple(TrustLedgerEventType.TOOL_EXECUTED, "REVIEW", "analyze_message + retrieve_incident_memory executed"),
            Triple(TrustLedgerEventType.AI_ASSESSMENT, "HIGH", "Synthetic risk escalated to HIGH after coercion cues"),
            Triple(TrustLedgerEventType.ACTION_AUTHORIZED, "HIGH", "User authorized PAUSE_CALL protective action")
        )
        items.forEachIndexed { idx, (type, risk, msg) ->
            appendEvent(
                incidentId = inc,
                sessionId = sess,
                eventType = type,
                actor = "DEMO_SANDBOX",
                modelIdentity = "DEMO_SYNTHETIC_FIXTURE",
                riskBand = risk,
                summary = msg,
                evidenceRefs = listOf("demo-ev-${idx + 1}"),
                timestampMs = baseTs + idx * 1500L,
                eventId = "demo-ev-${idx + 1}",
                isDemo = true
            )
        }
        val evs = getEventsForIncident(inc, isDemo = true)
        markEventsSyncResult(
            evs.map { it.eventId },
            TrustLedgerSyncState.SYNCED,
            TrustLedgerVerificationStatus.VERIFIED,
            isDemo = true
        )
        getEventsForIncident(inc, isDemo = true)
    }

    fun demoModifyEvent(sequenceToTamper: Long = 3L): Boolean = synchronized(dbLock) {
        val cv = ContentValues().apply {
            put("summary", "TAMPERED_SUMMARY: Benign customer feedback only")
            put("risk_band", "LOW")
        }
        writableDatabase.update(
            TABLE_DEMO_EVENTS,
            cv,
            "incident_id = ? AND sequence_number = ?",
            arrayOf(DEMO_INCIDENT_ID, sequenceToTamper.toString())
        ) > 0
    }

    fun demoDeleteMiddleEvent(sequenceToDelete: Long = 3L): Boolean = synchronized(dbLock) {
        writableDatabase.delete(
            TABLE_DEMO_EVENTS,
            "incident_id = ? AND sequence_number = ?",
            arrayOf(DEMO_INCIDENT_ID, sequenceToDelete.toString())
        ) > 0
    }

    fun demoReorderEvents(): Boolean = synchronized(dbLock) {
        val db = writableDatabase
        val evs = getEventsForIncident(DEMO_INCIDENT_ID, isDemo = true)
        if (evs.size < 4) return@synchronized false
        val e2 = evs[1]
        val e3 = evs[2]
        db.beginTransaction()
        try {
            db.execSQL("UPDATE $TABLE_DEMO_EVENTS SET sequence_number = 9999 WHERE event_id = ?", arrayOf(e2.eventId))
            db.execSQL("UPDATE $TABLE_DEMO_EVENTS SET sequence_number = ? WHERE event_id = ?", arrayOf(e2.sequenceNumber, e3.eventId))
            db.execSQL("UPDATE $TABLE_DEMO_EVENTS SET sequence_number = ? WHERE event_id = ?", arrayOf(e3.sequenceNumber, e2.eventId))
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        true
    }

    fun demoReplayEvent(): Boolean = synchronized(dbLock) {
        val evs = getEventsForIncident(DEMO_INCIDENT_ID, isDemo = true)
        val first = evs.firstOrNull() ?: return@synchronized false
        val maxSeq = evs.maxOf { it.sequenceNumber }
        val cv = ContentValues().apply {
            put("event_id", "demo-replay-" + UUID.randomUUID().toString().take(8))
            put("incident_id", first.incidentId)
            put("session_id", first.sessionId)
            put("sequence_number", maxSeq + 1L)
            put("event_type", first.eventType.name)
            put("timestamp_ms", first.timestampMs)
            put("actor", first.actor)
            put("model_identity", first.modelIdentity)
            put("risk_band", first.riskBand)
            put("summary", first.summary)
            put("evidence_refs", JSONArray(first.evidenceRefs).toString())
            put("prev_hash", first.prevHash) // Replayed old prevHash breaks chain continuity
            put("event_hash", first.eventHash)
            put("sync_state", TrustLedgerSyncState.CONFLICT.name)
            put("verification_status", TrustLedgerVerificationStatus.PENDING_VERIFICATION.name)
            put("is_demo", 1)
        }
        writableDatabase.insert(TABLE_DEMO_EVENTS, null, cv) > 0L
    }

    private fun toValues(e: TrustLedgerEvent): ContentValues = ContentValues().apply {
        put("event_id", e.eventId)
        put("incident_id", e.incidentId)
        put("session_id", e.sessionId)
        put("sequence_number", e.sequenceNumber)
        put("event_type", e.eventType.name)
        put("timestamp_ms", e.timestampMs)
        put("actor", e.actor)
        put("model_identity", e.modelIdentity)
        put("risk_band", e.riskBand)
        put("summary", e.summary)
        put("evidence_refs", JSONArray(e.evidenceRefs).toString())
        put("prev_hash", e.prevHash)
        put("event_hash", e.eventHash)
        put("sync_state", e.syncState.name)
        put("verification_status", e.verificationStatus.name)
        put("is_demo", if (e.isDemoRecord) 1 else 0)
    }

    private fun fromCursor(c: android.database.Cursor): TrustLedgerEvent {
        val refsArr = runCatching {
            JSONArray(c.getString(c.getColumnIndexOrThrow("evidence_refs")))
        }.getOrNull() ?: JSONArray()
        val refs = buildList {
            for (i in 0 until refsArr.length()) add(refsArr.optString(i))
        }
        return TrustLedgerEvent(
            eventId = c.getString(c.getColumnIndexOrThrow("event_id")),
            incidentId = c.getString(c.getColumnIndexOrThrow("incident_id")),
            sessionId = c.getString(c.getColumnIndexOrThrow("session_id")),
            sequenceNumber = c.getLong(c.getColumnIndexOrThrow("sequence_number")),
            eventType = runCatching {
                TrustLedgerEventType.valueOf(c.getString(c.getColumnIndexOrThrow("event_type")))
            }.getOrDefault(TrustLedgerEventType.AI_ASSESSMENT),
            timestampMs = c.getLong(c.getColumnIndexOrThrow("timestamp_ms")),
            actor = c.getString(c.getColumnIndexOrThrow("actor")),
            modelIdentity = c.getString(c.getColumnIndexOrThrow("model_identity")),
            riskBand = c.getString(c.getColumnIndexOrThrow("risk_band")),
            summary = c.getString(c.getColumnIndexOrThrow("summary")),
            evidenceRefs = refs,
            prevHash = c.getString(c.getColumnIndexOrThrow("prev_hash")),
            eventHash = c.getString(c.getColumnIndexOrThrow("event_hash")),
            syncState = runCatching {
                TrustLedgerSyncState.valueOf(c.getString(c.getColumnIndexOrThrow("sync_state")))
            }.getOrDefault(TrustLedgerSyncState.PENDING_SYNC),
            verificationStatus = runCatching {
                TrustLedgerVerificationStatus.valueOf(c.getString(c.getColumnIndexOrThrow("verification_status")))
            }.getOrDefault(TrustLedgerVerificationStatus.PENDING_VERIFICATION),
            isDemoRecord = c.getInt(c.getColumnIndexOrThrow("is_demo")) == 1
        )
    }
}
