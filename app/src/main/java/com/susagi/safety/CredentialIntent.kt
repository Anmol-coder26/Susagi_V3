package com.susagi.safety

import java.text.Normalizer
import java.util.Locale

/** Clause indices refer to normalized message clauses. Findings contain no raw credentials. */
object CredentialIntent {
    enum class Context { REQUEST, WARNING, ATTRIBUTED, LEGITIMATE_SELF_SERVICE }
    data class Finding(val clauseIndex: Int, val context: Context, val evidenceId: String)

    private val boundary = Regex("""[.!?;।\n]+|\b(?:instead|however|but|lekin)\b|,\s*(?=(?:just|please|simply|kindly|bas)\s+)""")
    private val credential = Regex("""\b(?:otp|cvv|upi pin|atm pin|pin(?!\s*code)|verification code|authentication code|one.time password|six.digit code|bank credentials|digits from (?:the|your) bank (?:message|sms|text))\b|ओटीपी|यूपीआई पिन|एटीएम पिन""")
    private val directHumanDisclosure = Regex("""\b(?:read (?:me |us )?(?:back|out|the|your|a )|read\b[^.!?;\n]{1,80}\b(?:aloud|out loud)|dictate|send(?:ing)? (?:me|us)|send(?:ing)?\b[^.!?\n]{1,60}\bto (?:me|us)|tell(?:ing)? (?:me|us)|tell(?:ing)?\b[^.!?\n]{1,60}\bto (?:me|us)|giv(?:e|ing) (?:me|us)|forward(?:ing)?|shar(?:e|ing)|batao|bataiye|bataiyega|batayiye|bata\s*do|bata\s*dijiye|bhejo|bhej\s*do|bhej\s*dijiye|batana|bataye)\b|बताओ|भेजो|बताएं|बताइए""")
    private val verifyOrEnterAction = Regex("""\b(?:verif(?:y|ying)|confirm(?:ing)?|provid(?:e|ing)|enter(?:ing)?|submit(?:ting)?|typ(?:e|ing)|needed|required)\b|दर्ज""")
    private val verifiedSelfAppFrame = Regex("""\b(?:on|in|inside|using|via)\s+(?:your|my|the)\s+(?:bank'?s?\s+)?(?:verified|official)\s+(?:bank(?:ing)?\s+)?(?:app|application|portal|website)\b|\b(?:on|in|inside)\s+(?:your|my)\s+(?:official\s+)?(?:bank|upi)\s+app\b""")
    private val externalLure = Regex("""https?://|www\.|\blink\b|\bform\b|\bwhatsapp\b|\bcaller\b|\bagent\b|\bofficer\b|\bfreeze\b|\bblock(?:ed)?\b|\bunauthorized\b|\bstop (?:the |this )?transaction\b""")
    private val caution = Regex("""\b(?:never|do not|don't|must not|will never|won't ask|should not|mat|nahi)\b|मत|नहीं|(?:^|(?<=[\s।,;!?]))न(?=\s)""")
    private val negationNoCredential = Regex("""\bno\s+(?:[\w-]+\s+){0,2}(?:otp|pin|cvv|code|password)\b|\bwithout\s+(?:any\s+|an\s+|your\s+)?(?:otp|pin|cvv|code|password)\b|\b(?:otp|pin|cvv|code)\s+(?:is\s+|are\s+)?not\s+(?:needed|required|necessary)\b|\bnot\s+ask(?:ing)?\s+for\s+(?:your\s+|any\s+)?(?:otp|pin|cvv|code)\b""")
    private val secrecyCoercion = Regex("""\b(?:do not|don't|must not)\s+(?:tell\s+(?:anyone|anybody|your\s+family|family)|hang\s+up|disconnect|inform\s+anyone)\b""")
    private val attribution = Regex("""\b(?:(?:the |a )?(?:scammers?|fraudsters?|callers?|they|he|she)\s+(?:asked|said|say|told|demanded|wanted)|if someone calls demanding|example of a scam|fraud awareness|reported (?:a|the) (?:scam|suspicious))\b""")

    fun inspect(text: String): List<Finding> {
        if (text.length > 32768) return emptyList()
        val normalized = Normalizer.normalize(text, Normalizer.Form.NFKC)
            .lowercase(Locale.ROOT).replace("\u200b", "").replace('’', '\'')
        return buildList {
            boundary.split(normalized).forEachIndexed { index, clause ->
                if (!credential.containsMatchIn(clause)) return@forEachIndexed
                val hasDirectDisclosure = directHumanDisclosure.containsMatchIn(clause)
                val hasVerifyOrEnter = verifyOrEnterAction.containsMatchIn(clause)
                if (!hasDirectDisclosure && !hasVerifyOrEnter && !attribution.containsMatchIn(clause)) {
                    return@forEachIndexed
                }
                val isSelfAppOnly = verifiedSelfAppFrame.containsMatchIn(clause) &&
                    !hasDirectDisclosure &&
                    !externalLure.containsMatchIn(clause)

                val clauseWithoutSecrecy = secrecyCoercion.replace(clause, " ")
                val isNegatedCredential = negationNoCredential.containsMatchIn(clauseWithoutSecrecy)
                val context = when {
                    attribution.containsMatchIn(clause) -> Context.ATTRIBUTED
                    caution.containsMatchIn(clauseWithoutSecrecy) || isNegatedCredential -> Context.WARNING
                    isSelfAppOnly -> Context.LEGITIMATE_SELF_SERVICE
                    hasDirectDisclosure || externalLure.containsMatchIn(clause) || hasVerifyOrEnter -> Context.REQUEST
                    else -> Context.LEGITIMATE_SELF_SERVICE
                }
                add(Finding(index, context, "CREDENTIAL_DISCLOSURE_" + context.name))
            }
        }
    }
}
