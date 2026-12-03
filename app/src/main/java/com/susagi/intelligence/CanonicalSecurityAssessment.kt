package com.susagi.intelligence

import com.guardian.app.LinkCheckActivity
import com.guardian.app.RiskStatus
import com.susagi.safety.PaymentFields
import com.susagi.safety.Risk
import com.susagi.safety.SafetyBarrier
import com.susagi.safety.Signal
import java.util.Locale

enum class CanonicalInputType {
    MESSAGE,
    URL,
    QR_PAYLOAD,
    UPI_PAYMENT,
    CALL_TRANSCRIPT,
    ASSISTANT_QUERY
}

enum class ProtectiveActionRecommendation {
    ALLOW_WITH_GUIDANCE,
    CONFIRM_INDEPENDENTLY,
    HOLD_UNVERIFIED_DESTINATION,
    BLOCK_OR_DECLINE
}

enum class NavigationOutcome {
    ALLOW,
    REQUIRE_CONFIRMATION,
    HOLD_UNKNOWN,
    BLOCKED
}

/**
 * Canonical security evaluation produced across Message, Link, QR, UPI, Call, and Assistant pathways (Work Package C1).
 * Reuses authoritative offline rule engines rather than creating duplicate detectors.
 */
data class CanonicalSecurityAssessment(
    val inputType: CanonicalInputType,
    val claimedIdentity: String,
    val requestedAction: String,
    val destinationOrRecipient: String?,
    val detectedEvidence: List<String>,
    val threatCategory: String,
    val riskBand: Risk,
    val uncertainty: String,
    val inspectionLimitations: List<String>,
    val recommendedProtectiveAction: ProtectiveActionRecommendation,
    val navigationOutcome: NavigationOutcome,
    val explanationSource: String,
    val explanationEn: String,
    val explanationHi: String,
    val explanationHinglish: String
) {
    fun explanationForLanguage(languageCode: String): String {
        return when (languageCode.lowercase(Locale.ROOT).trim()) {
            "hi", "hindi", "हिंदी" -> explanationHi
            "hinglish", "hi-latn" -> explanationHinglish
            else -> explanationEn
        }
    }
}

data class NavigationPolicyResult(
    val outcome: NavigationOutcome,
    val riskBand: Risk,
    val threatCategory: String,
    val reason: String,
    val shouldLaunchDestination: Boolean,
    val assessment: CanonicalSecurityAssessment
)

object NavigationPolicy {
    fun evaluateDestination(
        rawDestination: String,
        parentText: String? = null
    ): NavigationPolicyResult {
        val assessment = CanonicalSecurityEvaluator.assess(
            inputType = CanonicalInputType.URL,
            rawText = parentText?.takeIf { it.isNotBlank() } ?: rawDestination,
            explicitUrl = rawDestination
        )
        val outcome = assessment.navigationOutcome
        val shouldLaunch = outcome == NavigationOutcome.ALLOW
        val reason = when (outcome) {
            NavigationOutcome.BLOCKED ->
                "Blocked navigation: high-risk threat indicators detected (${assessment.detectedEvidence.firstOrNull() ?: assessment.threatCategory})."
            NavigationOutcome.HOLD_UNKNOWN ->
                "Destination held (UNKNOWN): offline rules could not validate or parse this target safely without live lookup."
            NavigationOutcome.REQUIRE_CONFIRMATION ->
                "Confirmation required: destination carries unverified indicators (${assessment.detectedEvidence.firstOrNull() ?: assessment.threatCategory})."
            NavigationOutcome.ALLOW ->
                "No known local threat indicators triggered; proceed only if you trust the sender."
        }
        return NavigationPolicyResult(
            outcome = outcome,
            riskBand = assessment.riskBand,
            threatCategory = assessment.threatCategory,
            reason = reason,
            shouldLaunchDestination = shouldLaunch,
            assessment = assessment
        )
    }
}

object CanonicalSecurityEvaluator {

    private val upiUriRegex = Regex("""upi://pay[^\s"'<>]+""", RegexOption.IGNORE_CASE)

    fun assess(
        inputType: CanonicalInputType,
        rawText: String,
        explicitUrl: String? = null,
        language: String = "en",
        nativeLlamaSynthesizer: ((String) -> String?)? = null
    ): CanonicalSecurityAssessment {
        val trimmed = rawText.trim()
        val urlCandidate = explicitUrl?.trim()?.takeIf { it.isNotBlank() }
        val upiMatch = upiUriRegex.find(urlCandidate ?: trimmed)?.value
        val paymentInspection = upiMatch?.let { PaymentFields.inspectUri(it, trimmed) }

        val targetForBarrier = urlCandidate ?: upiMatch
        val barrier = if (targetForBarrier != null) {
            SafetyBarrier.analyzeSync(targetForBarrier, trimmed)
        } else {
            SafetyBarrier.analyzeMessageSync(trimmed)
        }

        val linkVerdict = urlCandidate?.let { LinkCheckActivity.evaluateLinkSafety(it) }
        val isEducationalOrReport = barrier.risk == Risk.LOW &&
            (EducationalContentDetector.isEducationalOrAnalysis(trimmed) ||
                SafetyBarrier.isLegitimateSelfAuthOnly(trimmed)) &&
            (linkVerdict == null || linkVerdict.status == RiskStatus.Low) &&
            (paymentInspection == null || (!paymentInspection.isAdvanceFeeOrReverseDebit && paymentInspection.isValid))

        val isInvalidOrPollutedUpi = paymentInspection != null && !paymentInspection.isValid
        val isReverseDebit = paymentInspection?.isAdvanceFeeOrReverseDebit == true

        val effectiveRisk = when {
            isEducationalOrReport -> Risk.LOW
            barrier.risk == Risk.UNKNOWN && (linkVerdict?.status == RiskStatus.High || isReverseDebit) -> Risk.HIGH
            barrier.risk == Risk.UNKNOWN -> Risk.UNKNOWN
            barrier.risk == Risk.HIGH || linkVerdict?.status == RiskStatus.High || isReverseDebit || isInvalidOrPollutedUpi -> Risk.HIGH
            barrier.risk == Risk.REVIEW || linkVerdict?.status == RiskStatus.Suspicious || paymentInspection != null -> Risk.REVIEW
            else -> Risk.LOW
        }

        val detectedEvidence = buildList {
            barrier.evidence.forEach { ev -> add("[${ev.id.name}] ${ev.id.explanation}") }
            if (linkVerdict != null && linkVerdict.status != RiskStatus.Low) {
                add("${linkVerdict.title}: ${linkVerdict.detail}")
            }
            if (paymentInspection != null) {
                paymentInspection.payeeVpa?.let { add("Payee VPA: $it") }
                paymentInspection.payeeName?.let { add("Payee Name: $it") }
                paymentInspection.amount?.let { add("Amount: $it ${paymentInspection.currency ?: "INR"}") }
                paymentInspection.riskReason?.let { add(it) }
                if (paymentInspection.duplicateKeys.isNotEmpty()) {
                    add("Duplicate UPI parameters: ${paymentInspection.duplicateKeys.joinToString(", ")}")
                }
            }
        }.distinct().ifEmpty {
            listOf(
                when {
                    isEducationalOrReport -> "Context matches defensive warning, reported scam summary, or official self-service instruction."
                    effectiveRisk == Risk.UNKNOWN -> "Destination or payload could not be parsed or verified offline."
                    else -> "No known local scam indicators triggered."
                }
            )
        }

        val lower = trimmed.lowercase(Locale.ROOT)
        val claimedIdentity = inferClaimedIdentity(lower, paymentInspection?.payeeName)
        val requestedAction = inferRequestedAction(lower, barrier.evidence.map { it.id }, urlCandidate, upiMatch)
        val destinationOrRecipient = barrier.destinationHost?.takeIf { it.isNotBlank() }
            ?: paymentInspection?.payeeVpa
            ?: urlCandidate?.let { LinkCheckActivity.extractHost(it).takeIf { h -> h.isNotBlank() } }

        val threatCategory = when (effectiveRisk) {
            Risk.HIGH -> barrier.categories.firstOrNull()
                ?: linkVerdict?.title
                ?: if (isReverseDebit) "UPI Reverse-Debit / Advance-Fee Trap" else "High-Risk Fraud / Phishing"
            Risk.UNKNOWN -> "Unverified / Unparseable Destination (UNKNOWN)"
            Risk.REVIEW -> barrier.categories.firstOrNull()
                ?: if (paymentInspection != null) "Unverified UPI Payment Request" else "Unverified Suspicious Request"
            Risk.LOW -> if (isEducationalOrReport) "Defensive Advisory / Benign Context" else "No Known Threat Indicator"
        }

        val recommendedAction = when (effectiveRisk) {
            Risk.HIGH -> ProtectiveActionRecommendation.BLOCK_OR_DECLINE
            Risk.UNKNOWN -> ProtectiveActionRecommendation.HOLD_UNVERIFIED_DESTINATION
            Risk.REVIEW -> ProtectiveActionRecommendation.CONFIRM_INDEPENDENTLY
            Risk.LOW -> ProtectiveActionRecommendation.ALLOW_WITH_GUIDANCE
        }

        val navigationOutcome = when (effectiveRisk) {
            Risk.HIGH -> NavigationOutcome.BLOCKED
            Risk.UNKNOWN -> NavigationOutcome.HOLD_UNKNOWN
            Risk.REVIEW -> NavigationOutcome.REQUIRE_CONFIRMATION
            Risk.LOW -> NavigationOutcome.ALLOW
        }

        val limitations = buildList {
            add("Offline deterministic analysis cannot verify live server reputation, WHOIS registration, or dynamic HTTP redirects.")
            if (urlCandidate != null || barrier.destinations.isNotEmpty()) {
                add("SuSagi only inspects links routed through SuSagi Share or SafeBrowsing; links opened inside third-party app WebViews are not intercepted.")
            }
            if (nativeLlamaSynthesizer == null) {
                add("Native on-device Llama explanation model is not active for this call; deterministic grounded explanation used.")
            }
        }

        val uncertainty = when (effectiveRisk) {
            Risk.UNKNOWN -> "Inspection outcome is UNKNOWN (unparseable/unsupported/truncated input). Distinct from confirmed-malicious HIGH and confirmed-safe LOW."
            Risk.LOW -> "No configured local threat rule matched; absence of local signal does not guarantee live remote safety."
            else -> barrier.uncertainty
        }

        val nativeResult = nativeLlamaSynthesizer?.let { synth ->
            runCatching { synth(buildPromptForNativeLlama(inputType, threatCategory, requestedAction, detectedEvidence, language)) }
                .getOrNull()?.takeIf { it.isNotBlank() }
        }

        val explanationEn = nativeResult?.takeIf { language.lowercase(Locale.ROOT) == "en" }
            ?: buildEnglishExplanation(effectiveRisk, claimedIdentity, requestedAction, threatCategory, detectedEvidence, recommendedAction)
        val explanationHi = nativeResult?.takeIf { language.lowercase(Locale.ROOT).startsWith("hi") }
            ?: buildHindiExplanation(effectiveRisk, claimedIdentity, requestedAction, threatCategory, recommendedAction)
        val explanationHinglish = nativeResult?.takeIf { language.lowercase(Locale.ROOT) == "hinglish" }
            ?: buildHinglishExplanation(effectiveRisk, claimedIdentity, requestedAction, threatCategory, recommendedAction)

        return CanonicalSecurityAssessment(
            inputType = inputType,
            claimedIdentity = claimedIdentity,
            requestedAction = requestedAction,
            destinationOrRecipient = destinationOrRecipient,
            detectedEvidence = detectedEvidence,
            threatCategory = threatCategory,
            riskBand = effectiveRisk,
            uncertainty = uncertainty,
            inspectionLimitations = limitations,
            recommendedProtectiveAction = recommendedAction,
            navigationOutcome = navigationOutcome,
            explanationSource = if (nativeResult != null) "NATIVE_LLAMA_GROUNDED" else "OFFLINE_DETERMINISTIC",
            explanationEn = explanationEn,
            explanationHi = explanationHi,
            explanationHinglish = explanationHinglish
        )
    }

    private fun inferClaimedIdentity(lower: String, payeeName: String?): String = when {
        listOf("cbi", "police", "cybercrime", "customs", "enforcement directorate", "पुलिस", "सीबीआई").any { it in lower } ->
            "Claimed Law Enforcement / Government Authority"
        listOf("sbi", "hdfc", "icici", "axis", "pnb", "rbi", "bank", "बैंक").any { it in lower } ->
            "Claimed Banking / Financial Institution"
        listOf("electricity", "bijli", "fastag", "courier", "parcel", "बिजली", "पार्सल").any { it in lower } ->
            "Claimed Utility / Delivery Service"
        !payeeName.isNullOrBlank() -> "Payee label: $payeeName (unverified)"
        else -> "Unverified / Not Stated"
    }

    private fun inferRequestedAction(
        lower: String,
        signals: List<Signal>,
        urlCandidate: String?,
        upiMatch: String?
    ): String = when {
        Signal.OTP in signals -> "Disclose OTP / Verification Code"
        Signal.UPI in signals || Signal.PAYMENT in signals || upiMatch != null -> "Approve UPI Collect / Pay Money"
        Signal.APK in signals -> "Download / Install Android APK Package"
        Signal.REMOTE_ACCESS in signals || Signal.SCREEN_CREDENTIAL in signals -> "Install Remote Screen-Sharing App"
        Signal.ARREST in signals -> "Remain on Call / Transfer Funds to Avoid Arrest"
        Signal.KYC in signals || Signal.UTILITY in signals || Signal.FEE in signals || Signal.NOTICE in signals || urlCandidate != null ->
            "Open External Link or Submit Account Details"
        "otp" in lower || "pin" in lower -> "Credential Reference Detected (No Active Transfer/Disclosure Trigger)"
        else -> "No Sensitive Action Requested"
    }

    private fun buildPromptForNativeLlama(
        inputType: CanonicalInputType,
        category: String,
        requestedAction: String,
        evidence: List<String>,
        language: String
    ): String = "Explain briefly in $language without inventing any domain or bank claims. " +
        "Input=$inputType, Category=$category, Action=$requestedAction, Evidence=${evidence.take(3).joinToString("; ")}. " +
        "Answer: (1) What is suspicious, (2) What is requested, (3) Why it harms, (4) What to do instead."

    private fun buildEnglishExplanation(
        risk: Risk,
        identity: String,
        action: String,
        category: String,
        evidence: List<String>,
        recommendation: ProtectiveActionRecommendation
    ): String {
        val whatSuspicious = when (risk) {
            Risk.HIGH -> "$category ($identity). Signals: ${evidence.take(2).joinToString("; ")}"
            Risk.REVIEW -> "Unverified request from $identity ($category)."
            Risk.UNKNOWN -> "Destination or payload is unverified/unparseable locally (UNKNOWN)."
            Risk.LOW -> "No active threat rule matched ($category)."
        }
        val whyHarm = when (risk) {
            Risk.HIGH -> "Sharing OTP/PIN, approving UPI collect requests for refunds, or installing APKs outside official stores causes immediate financial theft or device takeover."
            Risk.REVIEW -> "Proceeding without independent verification can result in unintended payment debit or phishing exposure."
            Risk.UNKNOWN -> "Opening unverified or opaque targets carries unknown risk."
            Risk.LOW -> "Still verify unexpected requests independently because offline checks do not inspect live remote servers."
        }
        val whatToDo = when (recommendation) {
            ProtectiveActionRecommendation.BLOCK_OR_DECLINE -> "Do NOT open links, share codes, or pay. Decline the request and use only the organization's official app or helpline 1930."
            ProtectiveActionRecommendation.HOLD_UNVERIFIED_DESTINATION -> "Hold navigation and verify the exact official address independently before opening."
            ProtectiveActionRecommendation.CONFIRM_INDEPENDENTLY -> "Verify the sender through a trusted saved number or official portal before acting."
            ProtectiveActionRecommendation.ALLOW_WITH_GUIDANCE -> "Only enter credentials or PINs inside your own verified official app when you initiated the action."
        }
        return "What is suspicious: $whatSuspicious\n" +
            "What is requested: $action\n" +
            "Why it could cause harm: $whyHarm\n" +
            "What to do instead: $whatToDo"
    }

    private fun buildHindiExplanation(
        risk: Risk,
        identity: String,
        action: String,
        category: String,
        recommendation: ProtectiveActionRecommendation
    ): String {
        val suspicious = when (risk) {
            Risk.HIGH -> "$category ($identity) से जुड़े उच्च-जोखिम धोखाधड़ी संकेत मिले हैं।"
            Risk.REVIEW -> "$identity से असत्यापित अनुरोध मिला है ($category)।"
            Risk.UNKNOWN -> "यह लिंक या डेटा ऑफ़लाइन सत्यापित नहीं हो सका (UNKNOWN)।"
            Risk.LOW -> "स्थानीय नियम जांच में कोई सक्रिय खतरा नहीं मिला।"
        }
        val harm = when (risk) {
            Risk.HIGH -> "ओटीपी/पिन साझा करने, रिफंड के लिए यूपीआई पिन डालने या अनजान एपीके इंस्टॉल करने से तुरंत आर्थिक नुकसान या फोन हैक हो सकता है।"
            Risk.REVIEW -> "बिना स्वतंत्र सत्यापन के आगे बढ़ने पर पैसे कटने या फ़िशिंग का खतरा हो सकता है।"
            Risk.UNKNOWN -> "असत्यापित लिंक खोलना असुरक्षित हो सकता है।"
            Risk.LOW -> "ऑफ़लाइन जांच लाइव सर्वर नहीं देख सकती, इसलिए अनजान अनुरोध की पुष्टि स्वयं करें।"
        }
        val advice = when (recommendation) {
            ProtectiveActionRecommendation.BLOCK_OR_DECLINE -> "लिंक न खोलें, ओटीपी या पैसे न भेजें। आधिकारिक ऐप से जांच करें या 1930 पर रिपोर्ट करें।"
            ProtectiveActionRecommendation.HOLD_UNVERIFIED_DESTINATION -> "इस पते को रोकें और आधिकारिक ऐप या वेबसाइट से स्वयं पुष्टि करें।"
            ProtectiveActionRecommendation.CONFIRM_INDEPENDENTLY -> "कार्रवाई करने से पहले सहेजे गए आधिकारिक नंबर से पुष्टि करें।"
            ProtectiveActionRecommendation.ALLOW_WITH_GUIDANCE -> "ओटीपी या पिन केवल अपने सत्यापित आधिकारिक बैंकिंग ऐप में ही दर्ज करें।"
        }
        return "संदिग्ध क्या है: $suspicious\n" +
            "क्या मांगा जा रहा है: $action\n" +
            "नुकसान क्यों हो सकता है: $harm\n" +
            "इसके बजाय क्या करें: $advice"
    }

    private fun buildHinglishExplanation(
        risk: Risk,
        identity: String,
        action: String,
        category: String,
        recommendation: ProtectiveActionRecommendation
    ): String {
        val suspicious = when (risk) {
            Risk.HIGH -> "$category ($identity) ke high-risk scam signals mile hain."
            Risk.REVIEW -> "$identity ki taraf se unverified request aayi hai ($category)."
            Risk.UNKNOWN -> "Yeh link ya payload offline verify nahi ho paya (UNKNOWN)."
            Risk.LOW -> "Local check mein koi active scam indicator nahi mila."
        }
        val harm = when (risk) {
            Risk.HIGH -> "OTP/PIN batane, refund ke naam par UPI approve karne ya unknown APK install karne se turant paise chori ho sakte hain."
            Risk.REVIEW -> "Bina independent verify kiye aage badhne se payment katne ya phishing ka risk hai."
            Risk.UNKNOWN -> "Unverified destination open karna unsafe ho sakta hai."
            Risk.LOW -> "Offline scan live remote server check nahi karta, isliye unknown sender ko khud verify karein."
        }
        val advice = when (recommendation) {
            ProtectiveActionRecommendation.BLOCK_OR_DECLINE -> "Link mat kholiye, OTP ya paise mat bhejiye. Sirf official app use karein ya 1930 par call karein."
            ProtectiveActionRecommendation.HOLD_UNVERIFIED_DESTINATION -> "Destination hold rakhein aur official website/app se khud confirm karein."
            ProtectiveActionRecommendation.CONFIRM_INDEPENDENTLY -> "Kisi bhi payment ya login se pehle saved official number par confirm karein."
            ProtectiveActionRecommendation.ALLOW_WITH_GUIDANCE -> "OTP ya PIN sirf apne verified official bank app mein hi enter karein."
        }
        return "Kya suspicious hai: $suspicious\n" +
            "Kya karne ko kaha gaya hai: $action\n" +
            "Nuksan kyun ho sakta hai: $harm\n" +
            "Ab kya karein: $advice"
    }
}
