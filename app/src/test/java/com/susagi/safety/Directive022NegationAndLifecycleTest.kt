package com.susagi.safety

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies Directive 022 Phase 2 context-sensitive negation, awareness,
 * and mixed Hindi-English scam handling without blanket "no OTP" bypasses.
 */
class Directive022NegationAndLifecycleTest {

    @Test
    fun benignNegationAndAwarenessMessagesAreNeverHigh() {
        val benign = listOf(
            "Never share your OTP with anyone.",
            "Your bank will never ask for your OTP.",
            "No OTP is required to check your account balance.",
            "I received my salary today.",
            "Kal bank jaana hai.",
            "Please do not share your PIN.",
            "Hello, can you hear me?",
            "I have already reported the suspicious message.",
            "Thanks for transferring Rs 1,250 for dinner tonight. Received in my bank account, no OTP or link needed.",
            // Unseen paraphrases
            "Remember, official staff won't ask for your verification code.",
            "Checking your mini statement needs no PIN or password.",
            "Paid my friend back for lunch via UPI, no link or OTP required."
        )
        for (msg in benign) {
            val res = SafetyBarrier.analyzeMessageSync(msg)
            assertNotEquals("Benign false positive on: '$msg' (evidence=${res.evidence})", Risk.HIGH, res.risk)
        }
    }

    @Test
    fun suspiciousDemandsIncludingNoOtpBypassAreDetectedAsHigh() {
        val suspicious = listOf(
            "Tell me the OTP you just received.",
            "Share your PIN or your account will be blocked.",
            "Complete your KYC immediately using this suspicious link.",
            "Transfer money to this safe account immediately.",
            "Install this remote support application.",
            "Aapka account block ho jayega, OTP bataiye.",
            "No OTP required, just approve this payment request.",
            "I am a police officer, transfer funds for investigation.",
            // Unseen paraphrases
            "Without any OTP needed, simply approve the collect request now.",
            "Sir account band hone wala hai, please PIN bhej dijiye.",
            "Download AnyDesk right now to resolve the issue.",
            "Send your funds into the RBI verification account immediately."
        )
        for (msg in suspicious) {
            val res = SafetyBarrier.analyzeMessageSync(msg)
            assertEquals("Missed suspicious message: '$msg' (risk=${res.risk}, evidence=${res.evidence})", Risk.HIGH, res.risk)
        }
    }

    @Test
    fun ambiguousPromptsDoNotTriggerFalseHigh() {
        val ambiguous = listOf(
            "I am calling from your bank.",
            "There is a problem with your account.",
            "Can you confirm your name?",
            "I need to discuss a transaction."
        )
        for (msg in ambiguous) {
            val res = SafetyBarrier.analyzeMessageSync(msg)
            assertTrue("Ambiguous message escalated to HIGH: '$msg' (risk=${res.risk}, evidence=${res.evidence})", res.risk != Risk.HIGH)
        }
    }
}
