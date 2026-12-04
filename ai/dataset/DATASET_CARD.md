# Dataset Card — `susagi_cybersec_v1` (SuSagi Guardian V3 Cybersecurity Dataset)

## 1. Summary & Scope
`susagi_cybersec_v1.0` (`2,736` JSONL records) is a privacy-preserving, structured multilingual cybersecurity dataset designed to fine-tune and evaluate on-device guardian models for Indian scam, phishing, payment-deception, and benign counterexample reasoning.

- **Splits (Strictly Family-Isolated):**
  - `train.jsonl`: `1,152` records (`16` template families)
  - `val.jsonl`: `648` records (`9` template families)
  - `test.jsonl`: `936` records (`13` template families, including exclusively held-out hinglish/coercion attacks, benign sensitive-keyword mentions, educational discussions, `UNCERTAIN` truncated snippets, and prompt-injection stress payloads)
- **Label Distribution:** `harmful` (`1,944`), `benign` (`720`), `uncertain` (`72`)
- **Language Coverage:** English (`1,872`), Hinglish (`432`), Devanagari Hindi (`360`), Romanized Hindi (`72`) with ~33% realistic ASR/spelling perturbations (`noise_profile = asr_or_spelling_noise`).
- **Input Types:** `sms_message` (`1,224`), `call_transcript` (`936`), `qr_payload` (`216`), `url_or_message` (`144`), `url` (`72`), `message_and_call` (`72`), `upi_payload_and_text` (`72`).

## 2. Taxonomy (28 Categories)
- **19 Harm Categories:** `banking_impersonation`, `fake_kyc_update`, `otp_credential_theft`, `upi_refund_scam`, `qr_payment_deception`, `digital_arrest`, `government_impersonation`, `electricity_disconnection`, `investment_fraud`, `fake_job_offer`, `loan_fraud`, `lottery_scam`, `remote_access_manipulation`, `malicious_apk_distribution`, `phishing_website`, `brand_impersonation`, `family_emergency_impersonation`, `secrecy_demand`, `psychological_coercion`.
- **9 Benign Counterexample Categories:** `benign_genuine_banking_notification`, `benign_legitimate_auth_instruction`, `benign_fraud_awareness_advisory`, `benign_educational_discussion`, `benign_quoted_scam_example`, `benign_ordinary_conversation`, `benign_legitimate_qr_payment`, `benign_normal_investment_discussion`, `benign_harmless_sensitive_mentions`.

## 3. Structured 11-Field Target Schema
Every example includes: `input_type`, `language`, `conversation_context`, `suspected_threat_category`, `claimed_identity`, `requested_action`, `relevant_evidence`, `risk_assessment`, `uncertainty`, `explanation`, `recommended_action`.

## 4. Provenance, Licensing & Privacy
- **Provenance:** Synthetic human-reviewed templates aligned with RBI, NPCI, and CERT-In public advisories (`synthetic_reviewed_*_pattern`, `curated_fixture_v1`, `synthetic_adversarial_injection_test`).
- **Privacy Guarantee:** Zero private phone messages, contacts, real OTPs, real PAN/Aadhaar numbers, or live malicious domains. Synthetic domains use `.example.*` and VPAs use `@demo`.
- **License:** `Apache-2.0`.
- **Anti-Leakage Check:** Enforced via `python ai/dataset/validate_dataset.py` (`errors_count = 0`, 0 template-family overlap, 0 normalized-text overlap across splits, 100% substring-grounded evidence).
