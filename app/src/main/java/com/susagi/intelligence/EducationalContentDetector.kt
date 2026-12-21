package com.susagi.intelligence

import com.susagi.safety.CredentialIntent
import java.util.Locale

/**
 * Educational, Advisory, and Technical Content Detector.
 *
 * Distinguishes security analysis, technical discussions, educational advisories,
 * and defensive warnings from active cyber attack execution.
 * Never suppresses a message that contains an unnegated malicious link/UPI/credential/payment directive
 * even when preceded by educational boilerplate.
 */
object EducationalContentDetector {

    private val educationalPhrases = listOf(
        "researchers found", "cve-", "vulnerability", "advisory",
        "protect against", "how to avoid", "cybersecurity training",
        "security tip", "security awareness", "best practices", "whitepaper",
        "threat report", "infosec", "educational purpose", "awareness campaign",
        "cert-in", "advisory notice", "guidelines to stay safe", "tips to prevent",
        "warning signs of scam", "learn how to identify", "security training",
        "cyber hygiene", "security researchers", "threat actor",
        "incident response", "security recommendations", "scam awareness",
        "scammers often", "attackers use", "common scam tactics", "never fall for",
        "stay safe from", "how scammers operate", "beware of", "do not be fooled",
        "case study", "detection rule", "indicator of compromise", "iocs",
        "mitre att&ck", "proof of concept", "cyber crime awareness", "awareness club", "preparing slides", "explaining how",
        "cybersecurity", "master directive", "arm ai-soc", "unit test", "regression test",
        "false positive", "safebrowsing", "link shield",
        // Advisory & reminder signals
        "awareness advisory", "safety reminder", "cyber awareness",
        "digital safety workshop", "cyber fraud scripts", "legitimate banks never", "reviewing sample",
        // Reported third-person scam narratives (not incoming attack instructions)
        "the scammer asked me", "scammer asked me", "the caller asked me",
        "already reported", "reported the suspicious",
        "no otp is required", "no otp required", "no otp needed", "bank will never ask",
        // Hindi / Hinglish phrases
        "जागरूकता", "बचने के उपाय", "सुरक्षा उपाय", "सुरक्षा सूचना", "जनहित सूचना", "सावधान रहें",
        "धोखाधड़ी से कैसे बचें", "जागरूक रहें", "साइबर सुरक्षा टिप्स",
        "शिकायत दर्ज करें", "स्कैम से बचें", "सुरक्षा दिशा-निर्देश", "savdhan rahein", "satark rahein"
    )

    private val quotedScamPatterns = listOf(
        Regex("""(?i)\b(?:university|digital safety)\b[^.!?\n]{0,80}\b(?:workshop|students|recognize|scripts|fraud)\b"""),
        Regex("""(?i)\b(?:reviewing|analyzing|studying)\s+(?:sample|example)\s+(?:cyber\s+)?(?:fraud|scam)\b"""),
        Regex("""(?i)\bfake\s+(?:otp|arrest|warrant|police|escrow)\b"""),
        Regex("""(?i)\blegitimate\s+banks?\b[^.!?\n]{0,40}\b(?:never|do not|don't|must not)\b"""),
        Regex("""(?i)\b(?:scammers? (?:say|claim|ask|write|use|told me)|example(?: of)?(?: a)? scam|user reported|received a message|reported that)\s*:?\s*["'“][^"'”\n]+["'”]"""),
        Regex("""(?i)\b(?:if (?:someone|a caller|an unknown person) (?:calls|asks|demands))\b"""),
        Regex("""(?i)\b(?:never|do not|don't|must not|will never)\s+(?:ask(?:\s+you\s+to|\s+for)?|demand|request|collect|give|share|send|transfer|verify|confirm|provide|enter|download|install)(?:\s+(?:or|and)\s+(?:ask(?:\s+for)?|demand|request|collect|give|share|send|transfer|verify|confirm|provide|enter|download|install))*\b""")
    )

    private val externalUriWithCallToAction = Regex(
        """(?i)(?:https?://|www\.|upi://)\S+.*?\b(?:verify|confirm|update|click|open|download|install|pay|claim|refund|approve|kyc)\b|\b(?:click|open|visit|download|install|update|verify|confirm|pay|approve)\b[^.!?\n]{0,80}(?:https?://|www\.|upi://)\S+"""
    )

    private val attackCallToActionKeywords = listOf(
        "click here", "click link", "open this link", "download apk", "install this",
        "transfer now", "send money to", "pay immediately", "share otp", "tell me otp",
        "tell your otp", "tell me the verification code", "give otp", "enter pin", "enter upi pin",
        "approve request", "approve this payment", "approve payment request", "accept collect", "connect anydesk", "install teamviewer",
        "install remote support", "install this remote support", "remote support application", "safe account",
        "do not hang up", "do not disconnect", "stay on the line", "room lock",
        "कमरा बंद", "फोन मत काटना", "पैसे भेजो", "ओटीपी बताओ", "पिन दर्ज करो", "तुरंत भेजो",
        "transfer to safe account", "pay to avoid arrest", "call immediately", "call electricity officer",
        "transfer ₹", "transfer rs", "transfer 50000", "send 50000", "pay 50000",
        "deposit 2000", "deposit fee", "deposit registration fee", "pay registration fee",
        "registration fee to activate", "deposit to activate",
        "डिजिटल अरेस्ट में रहें", "तुरंत डिजिटल अरेस्ट", "stay in digital arrest"
    )

    private val reportedExampleQuotes = Regex(
        """(?i)\b(?:scammers? (?:say|write|claim)|example(?: of)?(?: a)? scam(?: message)?)\s*:?\s*(?:"[^"\n]{1,240}"|“[^”\n]{1,240}”)"""
    )

    fun isEducationalOrAnalysis(text: String): Boolean {
        if (text.isBlank()) return false
        if (hasActionableAttackDirective(text)) return false
        val lower = text.lowercase(Locale.ROOT)
        if (educationalPhrases.any { lower.contains(it) }) {
            return true
        }
        if (quotedScamPatterns.any { it.containsMatchIn(text) }) {
            return true
        }
        return false
    }

    fun hasActionableAttackDirective(text: String): Boolean {
        if (text.isBlank()) return false
        val strippedQuotes = reportedExampleQuotes.replace(text, " ")
        val lower = strippedQuotes.lowercase(Locale.ROOT)
        if (externalUriWithCallToAction.containsMatchIn(strippedQuotes)) {
            return true
        }
        if (CredentialIntent.inspect(strippedQuotes).any { it.context == CredentialIntent.Context.REQUEST }) {
            return true
        }
        return attackCallToActionKeywords.any { kw ->
            val index = lower.indexOf(kw)
            if (index == -1) {
                false
            } else {
                val preceding = lower.substring(maxOf(0, index - 30), index)
                val isNegated = preceding.contains("never") || preceding.contains("don't") ||
                    preceding.contains("do not") || preceding.contains("should not") ||
                    preceding.contains("avoid") || preceding.contains("refuse") ||
                    preceding.contains("stop") || preceding.contains("report") ||
                    preceding.contains("mat ") || preceding.contains("nahi") ||
                    preceding.contains("मत") || preceding.contains("नहीं")
                !isNegated
            }
        }
    }
}
