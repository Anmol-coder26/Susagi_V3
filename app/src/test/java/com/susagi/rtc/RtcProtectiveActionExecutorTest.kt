package com.susagi.rtc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RtcProtectiveActionExecutorTest {

    private class FakeRtcSdkMediaBackend(
        var localMuted: Boolean = false,
        var remoteSubscribed: Boolean = true,
        var speakerphone: Boolean = true
    ) : RtcSdkMediaBackend {
        var nextLocalMuteRc: Int = 0
        var nextRemoteMuteRc: Int = 0
        var nextSpeakerRc: Int = 0
        var nextLeaveRc: Int = 0

        var muteLocalCalls = 0
        var muteRemoteCalls = 0
        var leaveCalls = 0

        override fun currentLocalMuted(): Boolean = localMuted
        override fun currentRemoteSubscribed(): Boolean = remoteSubscribed
        override fun currentSpeakerphone(): Boolean = speakerphone

        override fun muteLocalAudio(muted: Boolean): Int {
            muteLocalCalls++
            if (nextLocalMuteRc != 0) return nextLocalMuteRc
            localMuted = muted
            return 0
        }

        override fun muteAllRemoteAudio(muted: Boolean): Int {
            muteRemoteCalls++
            if (nextRemoteMuteRc != 0) return nextRemoteMuteRc
            remoteSubscribed = !muted
            return 0
        }

        override fun setSpeakerphone(enabled: Boolean): Int {
            if (nextSpeakerRc != 0) return nextSpeakerRc
            speakerphone = enabled
            return 0
        }

        override fun leaveChannel(): Int {
            leaveCalls++
            return nextLeaveRc
        }
    }

    @Test
    fun testValidation_rejectsExpiredInactiveMismatchedDuplicateAndUnsupported() {
        var now = 1_000_000L
        val backend = FakeRtcSdkMediaBackend()
        val executor = RtcProtectiveActionExecutor(backend, clockMs = { now })
        executor.startSession("sess-1")

        // Expired
        val expired = executor.execute(
            RtcProtectiveActionRequest("act-1", "sess-1", "inc-1", AuthorizedRtcAction.PAUSE_CALL, expiresAt = now - 1, idempotencyKey = "idem-exp")
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_EXPIRED, expired.status)
        assertFalse(expired.confirmed)
        assertEquals(0, backend.muteLocalCalls)

        // Session mismatch
        val mismatch = executor.execute(
            RtcProtectiveActionRequest("act-2", "sess-other", "inc-1", AuthorizedRtcAction.PAUSE_CALL, expiresAt = now + 10_000, idempotencyKey = "idem-mis")
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_SESSION_MISMATCH, mismatch.status)
        assertFalse(mismatch.confirmed)

        // Unsupported
        val unsupported = executor.execute(
            RtcProtectiveActionRequest("act-3", "sess-1", "inc-1", AuthorizedRtcAction.UNSUPPORTED, expiresAt = now + 10_000, idempotencyKey = "idem-unsup")
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_UNSUPPORTED_ACTION, unsupported.status)

        // Valid pause + duplicate idempotency
        val pause1 = executor.execute(
            RtcProtectiveActionRequest("act-4", "sess-1", "inc-1", AuthorizedRtcAction.PAUSE_CALL, expiresAt = now + 10_000, idempotencyKey = "idem-pause-1")
        )
        assertEquals(RtcActionExecutionStatus.CONFIRMED_PAUSED, pause1.status)
        assertTrue(pause1.confirmed)
        assertEquals(1, backend.muteLocalCalls)

        val pauseDup = executor.execute(
            RtcProtectiveActionRequest("act-4b", "sess-1", "inc-1", AuthorizedRtcAction.PAUSE_CALL, expiresAt = now + 10_000, idempotencyKey = "idem-pause-1")
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_DUPLICATE_IDEMPOTENCY, pauseDup.status)
        assertEquals(1, backend.muteLocalCalls)

        // Inactive after remote left
        executor.onRemoteParticipantLeft("sess-1")
        val afterLeave = executor.execute(
            RtcProtectiveActionRequest("act-5", "sess-1", "inc-1", AuthorizedRtcAction.RESUME_CALL, expiresAt = now + 10_000, idempotencyKey = "idem-res-after")
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_INACTIVE_SESSION, afterLeave.status)
    }

    @Test
    fun testPauseAndResume_preservesManualMuteState_andDetectsSdkFailures() {
        val backend = FakeRtcSdkMediaBackend(localMuted = true, remoteSubscribed = true, speakerphone = false)
        val executor = RtcProtectiveActionExecutor(backend, clockMs = { 5_000L })
        executor.startSession("sess-manual-mute")

        val pauseRes = executor.execute(
            RtcProtectiveActionRequest("act-p", "sess-manual-mute", "inc-2", AuthorizedRtcAction.PAUSE_CALL, expiresAt = 20_000L, idempotencyKey = "k-p")
        )
        assertEquals(RtcActionExecutionStatus.CONFIRMED_PAUSED, pauseRes.status)
        assertTrue(pauseRes.mediaPausedVerified)
        assertTrue(backend.localMuted)
        assertFalse(backend.remoteSubscribed)

        val resumeRes = executor.execute(
            RtcProtectiveActionRequest("act-r", "sess-manual-mute", "inc-2", AuthorizedRtcAction.RESUME_CALL, expiresAt = 20_000L, idempotencyKey = "k-r")
        )
        assertEquals(RtcActionExecutionStatus.CONFIRMED_RESUMED, resumeRes.status)
        assertTrue("Manually muted user MUST stay muted after resume!", backend.localMuted)
        assertTrue("Remote subscription restored cleanly", backend.remoteSubscribed)
        assertFalse("Speakerphone preference preserved", backend.speakerphone)

        // Now test SDK mute failure on pause
        val failBackend = FakeRtcSdkMediaBackend(localMuted = false, remoteSubscribed = true)
        failBackend.nextLocalMuteRc = -7
        val failExec = RtcProtectiveActionExecutor(failBackend, clockMs = { 5_000L })
        failExec.startSession("sess-fail")
        val failedPause = failExec.execute(
            RtcProtectiveActionRequest("act-f", "sess-fail", "inc-3", AuthorizedRtcAction.PAUSE_CALL, expiresAt = 20_000L, idempotencyKey = "k-f")
        )
        assertEquals(RtcActionExecutionStatus.EXECUTION_FAILED, failedPause.status)
        assertFalse(failedPause.confirmed)
        assertFalse(failedPause.mediaPausedVerified)
        assertFalse(failExec.isMediaPaused)
    }

    @Test
    fun testTerminateAndRaceConditions_emergencyGuard_llmConfidenceGuard_manualHangupDuringPause_newCallIsolation() {
        val cancelledSessions = mutableListOf<String>()
        val cleanedSessions = mutableListOf<Pair<String, Boolean>>()
        val backend = FakeRtcSdkMediaBackend(localMuted = false, remoteSubscribed = true)
        val executor = RtcProtectiveActionExecutor(
            backend = backend,
            clockMs = { 10_000L },
            onCancelStaleAiAndAudio = { cancelledSessions.add(it) },
            onSessionTerminatedCleanup = { sid, reconn -> cleanedSessions.add(sid to reconn) }
        )

        // 1. Emergency number blocked from automated media cutoff
        executor.startSession("sess-emerg")
        val emergRes = executor.execute(
            RtcProtectiveActionRequest(
                "act-e", "sess-emerg", "inc-e", AuthorizedRtcAction.TERMINATE_CALL,
                expiresAt = 50_000L, idempotencyKey = "k-e",
                strictPolicyAuthorized = true, corroboratedCriticalEvidence = true,
                peerNumberOrChannel = "1930"
            )
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_POLICY_GUARD, emergRes.status)
        assertEquals(0, backend.leaveCalls)

        // 2. LLM numerical confidence alone cannot terminate
        executor.startSession("sess-llm")
        val llmRes = executor.execute(
            RtcProtectiveActionRequest(
                "act-l", "sess-llm", "inc-l", AuthorizedRtcAction.TERMINATE_CALL,
                expiresAt = 50_000L, idempotencyKey = "k-l",
                strictPolicyAuthorized = true, corroboratedCriticalEvidence = true,
                llmNumericalScoreOnly = true
            )
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_POLICY_GUARD, llmRes.status)

        // 3. Manual hang-up during pause & duplicate termination safety
        val pauseRes = executor.execute(
            RtcProtectiveActionRequest("act-p2", "sess-llm", "inc-l", AuthorizedRtcAction.PAUSE_CALL, expiresAt = 50_000L, idempotencyKey = "k-p2")
        )
        assertTrue(pauseRes.confirmed)
        val hangup1 = executor.manualHangUp("sess-llm")
        assertEquals(RtcActionExecutionStatus.CONFIRMED_TERMINATED, hangup1.status)
        assertFalse(hangup1.autoReconnectAllowed)
        assertEquals(1, backend.leaveCalls)
        assertTrue(cancelledSessions.contains("sess-llm"))

        // Duplicate hang-up/termination must not invoke leaveChannel a second time
        val hangup2 = executor.manualHangUp("sess-llm")
        assertEquals(1, backend.leaveCalls)
        assertTrue(hangup2.confirmed)

        // 4. New call started invalidates old session delayed actions; strict termination works when corroborated
        executor.startSession("sess-new")
        val stalePause = executor.execute(
            RtcProtectiveActionRequest("act-stale", "sess-llm", "inc-l", AuthorizedRtcAction.PAUSE_CALL, expiresAt = 50_000L, idempotencyKey = "k-stale")
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_SESSION_MISMATCH, stalePause.status)

        val validTerm = executor.execute(
            RtcProtectiveActionRequest(
                "act-term", "sess-new", "inc-new", AuthorizedRtcAction.TERMINATE_CALL,
                expiresAt = 50_000L, idempotencyKey = "k-term",
                strictPolicyAuthorized = true, corroboratedCriticalEvidence = true
            )
        )
        assertEquals(RtcActionExecutionStatus.CONFIRMED_TERMINATED, validTerm.status)
        assertTrue(validTerm.confirmed)
        assertFalse(validTerm.autoReconnectAllowed)
        assertEquals(2, backend.leaveCalls)
        assertTrue(cleanedSessions.contains("sess-new" to false))
    }

    @Test
    fun testConsentWithdrawal_andResumeFailure_leaveManualHangupAvailable() {
        val backend = FakeRtcSdkMediaBackend(localMuted = false, remoteSubscribed = true)
        val executor = RtcProtectiveActionExecutor(backend, clockMs = { 10_000L })
        executor.startSession("sess-rc")

        executor.execute(
            RtcProtectiveActionRequest("act-p3", "sess-rc", "inc-rc", AuthorizedRtcAction.PAUSE_CALL, expiresAt = 50_000L, idempotencyKey = "k-p3")
        )
        backend.nextLocalMuteRc = -3
        val failRes = executor.execute(
            RtcProtectiveActionRequest("act-r3", "sess-rc", "inc-rc", AuthorizedRtcAction.RESUME_CALL, expiresAt = 50_000L, idempotencyKey = "k-r3")
        )
        assertEquals(RtcActionExecutionStatus.EXECUTION_FAILED, failRes.status)

        // Even after resume SDK failure, manual hang-up remains operational
        val hangup = executor.manualHangUp()
        assertEquals(RtcActionExecutionStatus.CONFIRMED_TERMINATED, hangup.status)
        assertFalse(executor.isSessionActive)

        // Consent withdrawal blocks subsequent action
        executor.startSession("sess-cw")
        executor.onConsentWithdrawn("sess-cw")
        val afterConsent = executor.execute(
            RtcProtectiveActionRequest("act-cw", "sess-cw", "inc-cw", AuthorizedRtcAction.PAUSE_CALL, expiresAt = 50_000L, idempotencyKey = "k-cw")
        )
        assertEquals(RtcActionExecutionStatus.REJECTED_INACTIVE_SESSION, afterConsent.status)
    }
}
