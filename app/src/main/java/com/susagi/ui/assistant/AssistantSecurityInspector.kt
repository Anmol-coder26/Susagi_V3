package com.susagi.ui.assistant

import com.guardian.app.LinkCheckActivity
import com.guardian.app.RiskStatus
import com.susagi.safety.PaymentFields
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier

data class AssistantToolInspection(
    val riskBand: String,
    val threatCategory: String,
    val evidence: List<String>,
    val explanation: String
)

/**
 * Canonical pure-Kotlin inspection facade for SuSagi Assistant security tools.
 * Delegates URL and UPI checks to [SafetyBarrier], [LinkCheckActivity], and [PaymentFields]
 * instead of duplicating weak local regexes.
 */
object AssistantSecurityInspector {
    private val upiUriRegex = Regex("""upi://pay[^\s"'<>]+""", RegexOption.IGNORE_CASE)

    suspend fun inspectUrl(rawUrl: String): AssistantToolInspection {
        val trimmed = rawUrl.trim()
        val linkVerdict = LinkCheckActivity.evaluateLinkSafety(trimmed)
        val barrier = SafetyBarrier.analyzeUrl(trimmed)

        val isHigh = linkVerdict.status == RiskStatus.High ||
            barrier.risk == Risk.HIGH ||
            barrier.risk == Risk.UNKNOWN
        val isReview = !isHigh && (linkVerdict.status == RiskStatus.Suspicious || barrier.risk == Risk.REVIEW)

        val riskBand = when {
            isHigh -> "HIGH"
            isReview -> "REVIEW"
            else -> "LOW"
        }

        val evidence = buildList {
            if (linkVerdict.status != RiskStatus.Low) {
                add("${linkVerdict.title}: ${linkVerdict.detail}")
            }
            barrier.evidence.forEach { ev -> add(ev.id.explanation) }
            val host = barrier.destinationHost ?: LinkCheckActivity.extractHost(trimmed)
            if (host.isNotBlank()) add("Destination host: $host")
        }.distinct().ifEmpty {
            listOf("No homoglyph spoofing, unauthorized APK download paths, or suspicious redirects detected locally.")
        }

        val threatCategory = when (riskBand) {
            "HIGH" -> barrier.categories.firstOrNull() ?: linkVerdict.title
            "REVIEW" -> barrier.categories.firstOrNull() ?: linkVerdict.title
            else -> "Benign Web Navigation"
        }

        val explanation = when (riskBand) {
            "HIGH" -> "🚨 HIGH-RISK LINK DETECTED (${threatCategory}):\n\n" +
                "${barrier.explanation}\n\n" +
                "Note: ${barrier.uncertainty}\n\n" +
                "Recommended Action:\n• DO NOT open this link or install any downloaded file.\n" +
                "• Verify directly through the organization's official app or bookmarked website."
            "REVIEW" -> "⚠️ CAUTION ADVISED ON LINK (${threatCategory}):\n\n" +
                "${barrier.explanation}\n\n" +
                "Note: ${barrier.uncertainty}\n\n" +
                "Guidance:\n• Confirm the sender independently before visiting."
            else -> "✅ LOCAL LINK INSPECTION COMPLETE:\n\n" +
                "No deceptive homoglyphs, userinfo spoofs, shorteners, raw IP hosts, or APK paths were identified locally. " +
                "${barrier.uncertainty}"
        }

        return AssistantToolInspection(
            riskBand = riskBand,
            threatCategory = threatCategory,
            evidence = evidence,
            explanation = explanation
        )
    }

    suspend fun inspectUpi(rawInput: String): AssistantToolInspection {
        val trimmed = rawInput.trim()
        val upiMatch = upiUriRegex.find(trimmed)?.value
        val paymentInspection = upiMatch?.let { PaymentFields.inspectUri(it, trimmed) }
        val barrier = if (upiMatch != null) {
            SafetyBarrier.analyze(upiMatch, trimmed)
        } else {
            SafetyBarrier.analyzeMessage(trimmed)
        }

        val isInvalidOrPollutedUpi = paymentInspection != null && !paymentInspection.isValid
        val isReverseDebit = paymentInspection?.isAdvanceFeeOrReverseDebit == true
        val isHigh = barrier.risk == Risk.HIGH || barrier.risk == Risk.UNKNOWN || isReverseDebit || isInvalidOrPollutedUpi
        val isReview = !isHigh && (barrier.risk == Risk.REVIEW || paymentInspection != null)

        val riskBand = when {
            isHigh -> "HIGH"
            isReview -> "REVIEW"
            else -> "LOW"
        }

        val evidence = buildList {
            if (paymentInspection != null) {
                paymentInspection.payeeVpa?.let { add("Payee VPA: $it") }
                paymentInspection.payeeName?.let { add("Payee Name: $it") }
                paymentInspection.amount?.let { add("Amount: $it ${paymentInspection.currency ?: "INR"}") }
                paymentInspection.riskReason?.let { add(it) }
                if (paymentInspection.duplicateKeys.isNotEmpty()) {
                    add("Duplicate UPI parameters detected: ${paymentInspection.duplicateKeys.joinToString(", ")}")
                }
                if (paymentInspection.isAdvanceFeeOrReverseDebit) {
                    add("UPI collect/cashback reverse-debit indicator detected in payment note")
                }
            }
            barrier.evidence.forEach { ev -> add(ev.id.explanation) }
        }.distinct().ifEmpty {
            listOf("Standard payment inquiry; no reverse-debit or credential trap detected locally.")
        }

        val threatCategory = when {
            isHigh -> barrier.categories.firstOrNull() ?: "UPI Reverse-Debit / Malformed Payment Trap"
            isReview -> barrier.categories.firstOrNull() ?: "Unverified UPI Payment Request"
            else -> "Standard Payment Inquiry"
        }

        val explanation = when (riskBand) {
            "HIGH" -> "🚨 CRITICAL UPI PAYMENT RISK DETECTED:\n\n" +
                "You NEVER enter a UPI PIN or approve a collect request to receive money, refunds, or cashback.\n\n" +
                "Findings: ${evidence.joinToString("; ")}\n\n" +
                "Immediate Defensive Steps:\n" +
                "1. DECLINE the request in your UPI app.\n" +
                "2. Never scan a QR code to receive money.\n" +
                "3. If funds were debited, dial 1930 immediately."
            "REVIEW" -> "⚠️ UNVERIFIED UPI REQUEST — VERIFY BEFORE PAYING:\n\n" +
                "Findings: ${evidence.joinToString("; ")}\n\n" +
                "Approving with your UPI PIN always debits your bank account. Confirm the recipient independently."
            else -> "✅ UPI SAFETY GUIDANCE:\n\n" +
                "No reverse-debit or PIN-trap indicators detected locally. Enter your UPI PIN only when intentionally sending money to a verified recipient."
        }

        return AssistantToolInspection(
            riskBand = riskBand,
            threatCategory = threatCategory,
            evidence = evidence,
            explanation = explanation
        )
    }
}
