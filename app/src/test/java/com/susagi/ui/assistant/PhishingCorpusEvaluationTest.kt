package com.susagi.ui.assistant

import com.guardian.app.KeywordScorer
import com.susagi.intelligence.CanonicalInputType
import com.susagi.intelligence.CanonicalSecurityEvaluator
import com.susagi.intelligence.EducationalContentDetector
import com.susagi.intelligence.NavigationOutcome
import com.susagi.intelligence.NavigationPolicy
import com.susagi.intelligence.ProtectiveActionRecommendation
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Work Package C (C1-C6) independent verification suite:
 * - C1: CanonicalSecurityAssessment structured fields & non-duplication
 * - C2: Five required contextual OTP/intent sentences
 * - C3: KeywordScorer non-blocking sync execution, self-auth precision, mixed-message anti-bypass
 * - C4: 112-example independent evaluation corpus measuring TP, FP, TN, FN, Precision, Recall, F1 by language & category
 * - C5: Multilingual EN/HI/Hinglish 4-question explanations with grounded fallback & native hook
 * - C6: NavigationPolicy enforcing BLOCKED and HOLD_UNKNOWN without conflating UNKNOWN with HIGH or LOW
 */
class PhishingCorpusEvaluationTest {

    private data class CorpusEntry(
        val id: String,
        val expected: String,
        val language: String,
        val category: String,
        val inputType: CanonicalInputType,
        val text: String
    )

    private data class Metrics(
        var tp: Int = 0,
        var fp: Int = 0,
        var tn: Int = 0,
        var fn: Int = 0
    ) {
        val total: Int get() = tp + fp + tn + fn
        val precision: Double get() = if (tp + fp == 0) 1.0 else tp.toDouble() / (tp + fp)
        val recall: Double get() = if (tp + fn == 0) 1.0 else tp.toDouble() / (tp + fn)
        val f1: Double get() = if (precision + recall == 0.0) 0.0 else 2 * precision * recall / (precision + recall)
    }

    private fun unescapeUnicode(raw: String): String {
        val sb = StringBuilder()
        var i = 0
        while (i < raw.length) {
            if (i + 5 < raw.length && raw[i] == '\\' && raw[i + 1] == 'u') {
                val hex = raw.substring(i + 2, i + 6)
                val code = hex.toIntOrNull(16)
                if (code != null) {
                    sb.append(code.toChar())
                    i += 6
                    continue
                }
            }
            sb.append(raw[i])
            i++
        }
        return sb.toString()
    }

    private fun loadCorpus(): List<CorpusEntry> {
        val stream = javaClass.classLoader?.getResourceAsStream("eval/phishing_eval_corpus.tsv")
            ?: File("app/src/test/resources/eval/phishing_eval_corpus.tsv").takeIf { it.exists() }?.inputStream()
            ?: File("../app/src/test/resources/eval/phishing_eval_corpus.tsv").inputStream()
        return stream.bufferedReader(Charsets.UTF_8).useLines { lines ->
            lines.drop(1).filter { it.isNotBlank() }.map { line ->
                val parts = line.split('\t', limit = 6)
                CorpusEntry(
                    id = parts[0],
                    expected = parts[1],
                    language = parts[2],
                    category = parts[3],
                    inputType = CanonicalInputType.valueOf(parts[4]),
                    text = unescapeUnicode(parts[5])
                )
            }.toList()
        }
    }

    @Test
    fun c2_distinguishesFiveRequiredOtpContextStatements() {
        val sendOtp = CanonicalSecurityEvaluator.assess(CanonicalInputType.MESSAGE, "Send me your OTP.")
        assertEquals("Active demand must be HIGH", Risk.HIGH, sendOtp.riskBand)

        val neverSendOtp = CanonicalSecurityEvaluator.assess(CanonicalInputType.MESSAGE, "Never send anyone your OTP.")
        assertEquals("Defensive warning must be LOW", Risk.LOW, neverSendOtp.riskBand)

        val scammerAskedOtp = CanonicalSecurityEvaluator.assess(CanonicalInputType.MESSAGE, "The scammer asked me for my OTP.")
        assertEquals("Third-person scam report must be LOW", Risk.LOW, scammerAskedOtp.riskBand)

        val enterInVerifiedApp = CanonicalSecurityEvaluator.assess(
            CanonicalInputType.MESSAGE,
            "Enter the OTP on your bank's verified application."
        )
        assertEquals("Legitimate bank app 2FA guidance must be LOW", Risk.LOW, enterInVerifiedApp.riskBand)

        val stopTransactionCode = CanonicalSecurityEvaluator.assess(
            CanonicalInputType.MESSAGE,
            "Tell me the verification code to stop the transaction."
        )
        assertEquals("Fraudulent cancellation code demand must be HIGH", Risk.HIGH, stopTransactionCode.riskBand)
    }

    @Test
    fun c3_keywordScorerIsNonBlockingAndBlocksMixedEducationalBypass() {
        val mixedBypass = "Security tip: Never share your OTP. Click https://kyc-check.example/update.apk to verify account now."
        assertFalse(
            "Mixed educational prefix + active APK link must NOT be treated as benign educational content",
            EducationalContentDetector.isEducationalOrAnalysis(mixedBypass)
        )
        val report = KeywordScorer.score(mixedBypass)
        assertTrue("KeywordScorer must flag mixed bypass >= 85 without blocking", report.riskScore >= 85)

        val legitAuthReport = KeywordScorer.score("Enter the OTP on your bank's verified application.")
        assertTrue("Legitimate bank app auth must stay <= 25, got ${legitAuthReport.riskScore}", legitAuthReport.riskScore <= 25)
    }

    @Test
    fun c1_c5_canonicalAssessmentPopulatesTenFieldsAndMultilingualFourQuestions() {
        val assessment = CanonicalSecurityEvaluator.assess(
            inputType = CanonicalInputType.MESSAGE,
            rawText = "This is CBI Officer. Digital arrest warrant issued, wire INR 50,000 immediately to safe account.",
            language = "hi"
        )
        assertTrue(assessment.claimedIdentity.isNotBlank())
        assertTrue(assessment.requestedAction.isNotBlank())
        assertTrue(assessment.detectedEvidence.isNotEmpty())
        assertTrue(assessment.threatCategory.isNotBlank())
        assertEquals(Risk.HIGH, assessment.riskBand)
        assertTrue(assessment.uncertainty.isNotBlank())
        assertTrue(assessment.inspectionLimitations.isNotEmpty())
        assertEquals(ProtectiveActionRecommendation.BLOCK_OR_DECLINE, assessment.recommendedProtectiveAction)
        assertEquals("OFFLINE_DETERMINISTIC", assessment.explanationSource)

        // Check EN / HI / Hinglish 4-question structure
        assertTrue(assessment.explanationEn.contains("What is suspicious:"))
        assertTrue(assessment.explanationEn.contains("What is requested:"))
        assertTrue(assessment.explanationEn.contains("Why it could cause harm:"))
        assertTrue(assessment.explanationEn.contains("What to do instead:"))

        assertTrue(assessment.explanationHi.contains("संदिग्ध क्या है:"))
        assertTrue(assessment.explanationHi.contains("इसके बजाय क्या करें:"))

        assertTrue(assessment.explanationHinglish.contains("Kya suspicious hai:"))
        assertTrue(assessment.explanationHinglish.contains("Ab kya karein:"))

        // Verify optional native Llama path overrides source label cleanly
        val nativeAssessment = CanonicalSecurityEvaluator.assess(
            inputType = CanonicalInputType.MESSAGE,
            rawText = "Send me your OTP.",
            language = "en",
            nativeLlamaSynthesizer = { "Suspicious request for your OTP code." }
        )
        assertEquals("NATIVE_LLAMA_GROUNDED", nativeAssessment.explanationSource)
        assertEquals("Suspicious request for your OTP code.", nativeAssessment.explanationEn)
    }

    @Test
    fun c6_navigationPolicyDistinguishesUnknownFromHighAndSafe() {
        val maliciousApk = NavigationPolicy.evaluateDestination("https://sbi-kyc.example/app.apk")
        assertEquals(NavigationOutcome.BLOCKED, maliciousApk.outcome)
        assertEquals(Risk.HIGH, maliciousApk.riskBand)
        assertFalse(maliciousApk.shouldLaunchDestination)

        val unknownMalformed = NavigationPolicy.evaluateDestination("not a valid link :::")
        assertEquals(NavigationOutcome.HOLD_UNKNOWN, unknownMalformed.outcome)
        assertEquals(Risk.UNKNOWN, unknownMalformed.riskBand)
        assertNotEquals("UNKNOWN must remain distinct from confirmed-malicious HIGH", Risk.HIGH, unknownMalformed.riskBand)
        assertFalse("UNKNOWN target must be held, not auto-launched", unknownMalformed.shouldLaunchDestination)

        val officialBank = NavigationPolicy.evaluateDestination("https://www.sbi.co.in/")
        assertEquals(NavigationOutcome.ALLOW, officialBank.outcome)
        assertEquals(Risk.LOW, officialBank.riskBand)
        assertTrue(officialBank.shouldLaunchDestination)
        assertTrue(officialBank.assessment.inspectionLimitations.any { it.contains("third-party", ignoreCase = true) })
    }

    @Test
    fun c4_evaluateIndependent112ExampleCorpusWithPrecisionRecallF1() {
        val corpus = loadCorpus()
        assertTrue("Evaluation corpus must have >= 100 examples, got ${corpus.size}", corpus.size >= 100)

        val overall = Metrics()
        val byLanguage = linkedMapOf<String, Metrics>()
        val byCategory = linkedMapOf<String, Metrics>()
        val misclassified = mutableListOf<String>()

        for (entry in corpus) {
            val urlArg = if (entry.inputType == CanonicalInputType.URL) entry.text else null
            val canonical = CanonicalSecurityEvaluator.assess(
                inputType = entry.inputType,
                rawText = entry.text,
                explicitUrl = urlArg
            )
            // Any non-LOW risk band (HIGH / REVIEW / UNKNOWN) flags threat/caution intervention
            val predictedThreat = canonical.riskBand != Risk.LOW
            val expectedThreat = entry.expected == "THREAT"

            val langM = byLanguage.getOrPut(entry.language) { Metrics() }
            val catM = byCategory.getOrPut(entry.category) { Metrics() }

            fun record(m: Metrics) {
                when {
                    expectedThreat && predictedThreat -> m.tp++
                    !expectedThreat && predictedThreat -> m.fp++
                    !expectedThreat && !predictedThreat -> m.tn++
                    else -> m.fn++
                }
            }
            record(overall)
            record(langM)
            record(catM)

            if (expectedThreat != predictedThreat) {
                misclassified.add("${entry.id}[${entry.language}/${entry.category}] expected=${entry.expected} got=${canonical.riskBand} text=${entry.text.take(65)}")
            }
        }

        println("=== PHISHING CORPUS EVALUATION (${overall.total} examples) ===")
        println(String.format("OVERALL: TP=%d FP=%d TN=%d FN=%d Precision=%.3f Recall=%.3f F1=%.3f", overall.tp, overall.fp, overall.tn, overall.fn, overall.precision, overall.recall, overall.f1))
        byLanguage.forEach { (lang, m) ->
            println(String.format("LANG %-8s (n=%2d): TP=%2d FP=%2d TN=%2d FN=%2d P=%.3f R=%.3f F1=%.3f", lang, m.total, m.tp, m.fp, m.tn, m.fn, m.precision, m.recall, m.f1))
        }
        byCategory.forEach { (cat, m) ->
            println(String.format("CAT  %-28s (n=%2d): TP=%2d FP=%2d TN=%2d FN=%2d P=%.3f R=%.3f F1=%.3f", cat, m.total, m.tp, m.fp, m.tn, m.fn, m.precision, m.recall, m.f1))
        }
        if (misclassified.isNotEmpty()) {
            println("MISCLASSIFIED (${misclassified.size}):")
            misclassified.forEach { println("  - $it") }
        }

        assertTrue("Overall precision must be >= 0.90 (got ${overall.precision}; misclassified=$misclassified)", overall.precision >= 0.90)
        assertTrue("Overall recall must be >= 0.90 (got ${overall.recall}; misclassified=$misclassified)", overall.recall >= 0.90)
        assertTrue("Overall F1 must be >= 0.92 (got ${overall.f1}; misclassified=$misclassified)", overall.f1 >= 0.92)
    }
}
