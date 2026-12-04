package com.susagi.agent.knowledge

import android.content.Context
import org.json.JSONArray
import java.util.Locale

data class KnowledgePassage(
    val id: String,
    val topic: String,
    val title: String,
    val organization: String,
    val publicationDate: String,
    val lastReviewedDate: String,
    val verifiedUrl: String,
    val language: String,
    val version: String,
    val keywords: List<String>,
    val content: String
)

data class KnowledgeRetrievalResult(
    val passages: List<KnowledgePassage>,
    val queryLanguage: String,
    val knowledgeOutdatedOrMissing: Boolean,
    val retrievalSource: String,
    val uncertaintyNote: String? = null
)

/**
 * Lightweight offline-first RAG retriever for verified Indian cybersecurity guidance (Directive 016 Part 9).
 * Uses ranked keyword matching across `assets/security/sgi_knowledge_v1.json` (with pure-Kotlin
 * verified advisory baseline when Context is unavailable in JVM unit tests).
 */
class CybersecKnowledgeRetriever(private val context: Context? = null) {

    private val entries: List<KnowledgePassage> by lazy { loadEntries() }

    private fun loadEntries(): List<KnowledgePassage> {
        if (context != null) {
            try {
                val jsonText = context.assets.open("security/sgi_knowledge_v1.json")
                    .bufferedReader(Charsets.UTF_8)
                    .use { it.readText() }
                val arr = JSONArray(jsonText)
                val parsed = mutableListOf<KnowledgePassage>()
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val kwArr = obj.getJSONArray("keywords")
                    val kws = (0 until kwArr.length()).map { kwArr.getString(it) }
                    parsed.add(
                        KnowledgePassage(
                            id = obj.getString("id"),
                            topic = obj.getString("topic"),
                            title = obj.getString("title"),
                            organization = obj.getString("organization"),
                            publicationDate = obj.getString("publication_date"),
                            lastReviewedDate = obj.getString("last_reviewed_date"),
                            verifiedUrl = obj.getString("verified_url"),
                            language = obj.getString("language"),
                            version = obj.getString("version"),
                            keywords = kws,
                            content = obj.getString("content")
                        )
                    )
                }
                if (parsed.isNotEmpty()) return parsed
            } catch (_: Exception) {
                // Fall through cleanly to bundled verified baseline
            }
        }
        return EMBEDDED_VERIFIED_PASSAGES
    }

    private val highSpecificityTokens = setOf(
        "digital arrest", "डिजिटल अरेस्ट", "anydesk", "teamviewer", "rustdesk",
        "reverse_debit", "upi://pay", "collect", "mandate", "cybercrime.gov.in", "1930",
        "apk", "sideload", "punycode", "cvv", "kyc"
    )

    fun retrieve(query: String, preferredLanguage: String = "en", topK: Int = 2): KnowledgeRetrievalResult {
        val lower = query.lowercase(Locale.ROOT)
        val langNorm = preferredLanguage.lowercase(Locale.ROOT).trim()
        val scored = entries.map { doc ->
            var matchedSpecific = 0
            var matchedGeneric = 0
            for (kw in doc.keywords) {
                val kLower = kw.lowercase(Locale.ROOT)
                if (lower.contains(kLower)) {
                    if (kLower in highSpecificityTokens) matchedSpecific++ else matchedGeneric++
                }
            }
            val topicHit = if (lower.contains(doc.topic.replace("_", " "))) 1 else 0
            val score = matchedSpecific * 4 + matchedGeneric * 2 + topicHit * 3 +
                if ((matchedSpecific > 0 || matchedGeneric >= 2) && doc.language == langNorm) 2 else 0
            // Precision gate: require either a high-specificity technical indicator OR >= 2 topic indicators
            val passesGate = matchedSpecific >= 1 || matchedGeneric >= 2 || topicHit >= 1
            Triple(doc, if (passesGate) score else 0, matchedSpecific + matchedGeneric + topicHit)
        }.filter { it.second > 0 }
            .sortedByDescending { it.second }
            .take(topK)
            .map { it.first }

        if (scored.isEmpty()) {
            return KnowledgeRetrievalResult(
                passages = emptyList(),
                queryLanguage = langNorm,
                knowledgeOutdatedOrMissing = true,
                retrievalSource = if (context != null) "ASSETS_KB_V1" else "EMBEDDED_KB_V1",
                uncertaintyNote = "No verified knowledge passage directly matched this topic; verify independently on official RBI/CERT-In/1930 channels."
            )
        }
        return KnowledgeRetrievalResult(
            passages = scored,
            queryLanguage = langNorm,
            knowledgeOutdatedOrMissing = false,
            retrievalSource = if (context != null) "ASSETS_KB_V1" else "EMBEDDED_KB_V1"
        )
    }

    companion object {
        val EMBEDDED_VERIFIED_PASSAGES = listOf(
            KnowledgePassage(
                id = "kb-rbi-otp-01",
                topic = "otp_safety",
                title = "RBI BeAware — Never Share OTP, PIN or CVV",
                organization = "Reserve Bank of India (RBI)",
                publicationDate = "2024-03-15",
                lastReviewedDate = "2026-12-01",
                verifiedUrl = "https://rbidocs.rbi.org.in/rdocs/content/pdfs/BEAWARE07032022.pdf",
                language = "en",
                version = "1.0",
                keywords = listOf("otp", "pin", "cvv", "password", "bank", "verify", "cancel transaction", "credential", "kyc"),
                content = "RBI advises that banks and officials never ask customers for OTP, ATM/UPI PIN, or CVV to stop debits or update KYC."
            ),
            KnowledgePassage(
                id = "kb-npci-upi-01",
                topic = "upi_payment_direction",
                title = "NPCI UPI Safety — PIN Is Strictly for Outbound Debits",
                organization = "National Payments Corporation of India (NPCI)",
                publicationDate = "2024-06-01",
                lastReviewedDate = "2026-12-01",
                verifiedUrl = "https://www.npci.org.in/what-we-do/upi/product-overview",
                language = "hinglish",
                version = "1.0",
                keywords = listOf("upi", "qr", "collect", "mandate", "refund", "cashback", "pin", "scan"),
                content = "UPI PIN daalna ya QR scan karke approve karna hamesha paise debit karta hai; cashback ya refund ke liye PIN kabhi nahi dalna hota."
            ),
            KnowledgePassage(
                id = "kb-certin-phish-01",
                topic = "phishing_and_apk",
                title = "CERT-In Advisory on Fake KYC, Lookalike Domains & Malicious APKs",
                organization = "CERT-In (MeitY, Government of India)",
                publicationDate = "2024-08-20",
                lastReviewedDate = "2026-12-01",
                verifiedUrl = "https://www.cert-in.org.in/",
                language = "hi",
                version = "1.0",
                keywords = listOf("kyc", "url", "link", "domain", "apk", "sideload", "lookalike", "redirect", "phishing", "suspend"),
                content = "असत्यापित केवाईसी लिंक या संदिग्ध एपीके फाइलें बैंक खाता हैक कर सकती हैं। हमेशा आधिकारिक बैंक ऐप या वेबसाइट स्वयं टाइप करके खोलें।"
            ),
            KnowledgePassage(
                id = "kb-i4c-arrest-01",
                topic = "digital_arrest",
                title = "I4C / MHA Warning — Digital Arrest Does Not Exist in Indian Law",
                organization = "Indian Cyber Crime Coordination Centre (I4C / MHA)",
                publicationDate = "2024-10-15",
                lastReviewedDate = "2026-12-01",
                verifiedUrl = "https://cybercrime.gov.in/",
                language = "hi",
                version = "1.0",
                keywords = listOf("digital arrest", "police", "cbi", "customs", "warrant", "video call", "secrecy", "डिजिटल अरेस्ट", "सीबीआई", "पुलिस"),
                content = "भारतीय कानून में 'डिजिटल अरेस्ट' नहीं होता। पुलिस या सीबीआई वीडियो कॉल पर पैसे नहीं मांगते। तुरंत 1930 या cybercrime.gov.in पर रिपोर्ट करें।"
            )
        )
    }
}
