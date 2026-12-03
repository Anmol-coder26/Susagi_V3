package com.susagi.ui.assistant

import com.guardian.app.KeywordScorer
import com.guardian.app.RiskStatus
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ContextualPhishingUnificationTest {

    @Test
    fun `SBI card fraud OTP script scores HIGH in both SafetyBarrier and KeywordScorer`() = runBlocking {
        val sbiDialogue = "Good afternoon, this is SBI Card Fraud Prevention unit calling. " +
            "An unauthorized overseas debit of ₹45,000 was initiated from Dubai. " +
            "To freeze your card and cancel the transfer, please verify the 6-digit OTP code sent to your phone."

        val barrier = SafetyBarrier.analyzeMessage(sbiDialogue)
        assertEquals("SafetyBarrier must classify SBI OTP verification pretext as HIGH", Risk.HIGH, barrier.risk)

        val report = KeywordScorer.score(sbiDialogue)
        assertTrue("KeywordScorer must enforce >= 85 floor, got ${report.riskScore}", report.riskScore >= 85)
        assertEquals(RiskStatus.High, report.status)
    }

    @Test
    fun `benign OTP warning remains LOW in SafetyBarrier and KeywordScorer`() = runBlocking {
        val warning = "Never verify or share your 6-digit OTP code with anyone claiming to be from your bank."

        val barrier = SafetyBarrier.analyzeMessage(warning)
        assertEquals("Unexpected barrier evidence: ${barrier.evidence}", Risk.LOW, barrier.risk)

        val report = KeywordScorer.score(warning)
        assertEquals(RiskStatus.Low, report.status)
        assertTrue("Warning must remain <= 25, got ${report.riskScore}", report.riskScore <= 25)
    }

    @Test
    fun `Assistant URL inspector delegates to SafetyBarrier and LinkCheckActivity`() = runBlocking {
        val userinfoSpoof = AssistantSecurityInspector.inspectUrl("https://sbi.co.in@evil.example/login")
        assertEquals("HIGH", userinfoSpoof.riskBand)

        val apkDownload = AssistantSecurityInspector.inspectUrl("https://example.com/update.apk")
        assertEquals("HIGH", apkDownload.riskBand)

        val shortener = AssistantSecurityInspector.inspectUrl("https://bit.ly/kyc-update")
        assertTrue("Shortener must be HIGH or REVIEW, got ${shortener.riskBand}", shortener.riskBand in setOf("HIGH", "REVIEW"))

        val officialBank = AssistantSecurityInspector.inspectUrl("https://www.sbi.co.in/")
        assertEquals("LOW", officialBank.riskBand)
    }

    @Test
    fun `Assistant UPI inspector delegates to PaymentFields and SafetyBarrier`() = runBlocking {
        val cashbackTrap = AssistantSecurityInspector.inspectUpi(
            "upi://pay?pa=scammer@ybl&pn=Cashback%20Reward&am=5000&cu=INR&tn=Claim%20cashback%20now"
        )
        assertEquals("HIGH", cashbackTrap.riskBand)
        assertTrue(cashbackTrap.evidence.any { it.contains("scammer@ybl") })

        val pollutedUpi = AssistantSecurityInspector.inspectUpi(
            "upi://pay?pa=victim@ybl&pa=attacker@ybl&am=100"
        )
        assertEquals("HIGH", pollutedUpi.riskBand)
        assertTrue(pollutedUpi.evidence.any { it.contains("pa") })
    }
}
