/**
 * Unit tests for Feature 07: Multilingual AI Scam Detection & Localized Safety Assistant.
 * Covers English, Hindi, Kannada, Tamil, Telugu, code-mixed formats (Hinglish,
 * Kannada-English, Tamil-English, Telugu-English), prompt localization rules,
 * Unicode verbatim excerpt grounding, and bias-free legitimate regional alerts.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  TRANSLATION_REVIEW_CAVEAT,
  detectSubmissionLanguage,
} from "../server/multilingualDetector.ts";
import {
  buildAnalysisPrompt,
  inspectSenderInfo,
  validateAndCalibrateAnalysis,
} from "../server/analysisEngine.ts";

test("1. English phishing SMS is detected as English without false mixed-language tag", () => {
  const res = detectSubmissionLanguage(
    "URGENT: Your Chase account has been locked. Verify within 2 hours at https://chase-verify.xyz"
  );
  assert.equal(res.detectedLanguage, "English");
  assert.equal(res.primaryLanguageCode, "en");
  assert.equal(res.isMixedLanguage, false);
});

test("2. Hindi banking scam (Devanagari + English brand/OTP) detects Hindi/Hinglish and scam terms", () => {
  const hindiScam =
    "चेतावनी: आपका SBI खाता KYC अपडेट न होने के कारण तुरंत बंद हो जाएगा। कृपया अपना ओटीपी साझा करें।";
  const res = detectSubmissionLanguage(hindiScam);
  assert.equal(res.primaryLanguageCode, "hi");
  assert.ok(res.scriptsObserved.includes("Devanagari"));
  assert.ok(res.regionalScamTermsFound.includes("तुरंत"));
  assert.ok(res.regionalScamTermsFound.includes("ओटीपी"));
});

test("3. Kannada UPI scam (native script and Kannada-English) detects Kannada accurately", () => {
  const knNative =
    "ನಿಮ್ಮ ಯುಪಿಐ ಖಾತೆ verify ಮಾಡಿ ಇಲ್ಲದಿದ್ದರೆ ತಕ್ಷಣ block ಆಗುತ್ತದೆ. ಹಣ ಪಡೆಯಲು ಪಿನ್ ಹಾಕಿ.";
  const resNative = detectSubmissionLanguage(knNative);
  assert.equal(resNative.primaryLanguageCode, "kn");
  assert.equal(resNative.detectedLanguage, "Kannada-English");
  assert.equal(resNative.isMixedLanguage, true);
  assert.ok(resNative.regionalScamTermsFound.includes("ತಕ್ಷಣ"));

  const knRomanized =
    "Nimma UPI khate verify maadi illa andre taksna bandh agutte. Link click maadi hana kalsi.";
  const resRom = detectSubmissionLanguage(knRomanized);
  assert.equal(resRom.primaryLanguageCode, "kn");
  assert.equal(resRom.detectedLanguage, "Kannada-English");
  assert.equal(resRom.isMixedLanguage, true);
  assert.notEqual(resRom.detectedLanguage, "English");
});

test("4. Tamil fake job offer (Tamil script and Tamil-English) detects Tamil accurately", () => {
  const taNative =
    "வீட்டில் இருந்தபடியே வேலை! தினமும் ரூ.5000 சம்பாதிக்க உடனே பணம் செலுத்தி பதிவு செய்யுங்கள்.";
  const resNative = detectSubmissionLanguage(taNative);
  assert.equal(resNative.primaryLanguageCode, "ta");
  assert.equal(resNative.detectedLanguage, "Tamil");
  assert.ok(resNative.regionalScamTermsFound.includes("வேலை"));

  const taRomanized =
    "Work from home velai! Ungal bank account details udane anuppunga, panam kattanam seiyungal.";
  const resRom = detectSubmissionLanguage(taRomanized);
  assert.equal(resRom.primaryLanguageCode, "ta");
  assert.equal(resRom.detectedLanguage, "Tamil-English");
  assert.equal(resRom.isMixedLanguage, true);
});

test("5. Telugu investment scam (Telugu script and Telugu-English) detects Telugu accurately", () => {
  const teNative =
    "మీ పెట్టుబడిపై రెట్టింపు డబ్బు పొందండి! వెంటనే లింక్ క్లిక్ చేసి ఖాతా వివరాలు పంపండి.";
  const resNative = detectSubmissionLanguage(teNative);
  assert.equal(resNative.primaryLanguageCode, "te");
  assert.equal(resNative.detectedLanguage, "Telugu");
  assert.ok(resNative.regionalScamTermsFound.includes("వెంటనే"));

  const teRomanized =
    "Mee investment meeda double dabbulu geluchukondi! Ventane account verify cheyandi lekapothe offer miss avuthundi.";
  const resRom = detectSubmissionLanguage(teRomanized);
  assert.equal(resRom.primaryLanguageCode, "te");
  assert.equal(resRom.detectedLanguage, "Telugu-English");
  assert.equal(resRom.isMixedLanguage, true);
});

test("6. Mixed-language Hinglish WhatsApp scam is not misclassified as English", () => {
  const hinglish =
    "Dear customer, aapka bank account KYC update na hone ke karan turant band ho jayega. Abhi apna OTP bhejein.";
  const res = detectSubmissionLanguage(hinglish);
  assert.equal(res.primaryLanguageCode, "hi");
  assert.equal(res.detectedLanguage, "Hinglish (Hindi-English)");
  assert.equal(res.isMixedLanguage, true);
  assert.notEqual(res.detectedLanguage, "English");
});

test("7. Prompt localization, Unicode excerpt grounding, translation caveat, and bias-free legitimate regional notice", () => {
  const legitHindi =
    "आपके बैंक खाते में ₹1,500 जमा हुए हैं। यदि आपने यह लेन-देन नहीं किया है, तो सीधे अपने आधिकारिक बैंक ऐप में जाकर जांच करें।";
  const langInfo = detectSubmissionLanguage(legitHindi);
  assert.equal(langInfo.primaryLanguageCode, "hi");

  const prompt = buildAnalysisPrompt({
    channel: "message",
    content: legitHindi,
    senderInfo: "VK-SBIBNK",
    subject: "",
    hasImage: false,
    urlInspections: [],
    senderInspection: inspectSenderInfo("VK-SBIBNK"),
    languageInfo: langInfo,
    explanationLanguage: "kn",
  });

  assert.match(prompt, /Detected Input Language: Hindi/);
  assert.match(prompt, /Requested Explanation Language: Kannada \(kn\)/);
  assert.match(prompt, /EXACT verbatim substrings from the ORIGINAL submitted text/);

  // Legitimate regional notice must stay Safe even if translated
  const calibratedLegit = validateAndCalibrateAnalysis(
    {
      verdict: "Safe",
      riskScore: 10,
      scamCategory: "Legitimate Communication",
      impersonatedEntity: "None detected",
      summary: "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಗೆ ಹಣ ಜಮಾ ಆದ ಸಾಮಾನ್ಯ ಸೂಚನೆ.",
      translatedSubmission:
        "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಯಲ್ಲಿ ₹1,500 ಜಮಾ ಆಗಿದೆ. ನಿಮಗೆ ಇದು ತಿಳಿದಿಲ್ಲದಿದ್ದರೆ, ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ತೆರೆದು ಪರಿಶೀಲಿಸಿ.",
      redFlags: [],
      safetySignals: ["ಯಾವುದೇ OTP ಅಥವಾ ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್ ಕೇಳಲಾಗಿಲ್ಲ"],
      actionSteps: [],
      verificationChecklist: [],
      safeReplyDraft: "",
    },
    {
      content: legitHindi,
      senderInfo: "VK-SBIBNK",
      subject: "",
      hasScreenshot: false,
      urlInspections: [],
      senderInspection: inspectSenderInfo("VK-SBIBNK"),
      languageInfo: langInfo,
      explanationLanguage: "kn",
    }
  );

  assert.equal(calibratedLegit.verdict, "Safe");
  assert.equal(calibratedLegit.explanationLanguage, "kn");
  assert.equal(calibratedLegit.languageInfo?.primaryLanguageCode, "hi");
  assert.equal(calibratedLegit.translationCaveat, TRANSLATION_REVIEW_CAVEAT);
  assert.ok(calibratedLegit.translatedSubmission);

  // Verify Hindi verbatim excerpt is preserved intact by Unicode-aware grounding
  const hindiScam = "कृपया अपना ओटीपी तुरंत साझा करें वरना खाता बंद होगा।";
  const scamValidated = validateAndCalibrateAnalysis(
    {
      verdict: "High Risk",
      riskScore: 88,
      scamCategory: "OTP & Verification-Code Theft",
      impersonatedEntity: "Bank",
      summary: "Requests OTP urgently.",
      redFlags: [
        {
          title: "OTP demand",
          category: "Financial Request",
          severity: "High",
          tactic: "Artificial Urgency",
          excerpt: "ओटीपी तुरंत साझा करें",
          translatedExcerpt: "Share OTP immediately",
          explanation: "Banks never ask you to share an OTP.",
        },
      ],
      safetySignals: [],
      actionSteps: [],
      verificationChecklist: [],
      safeReplyDraft: "",
    },
    {
      content: hindiScam,
      senderInfo: "",
      subject: "",
      hasScreenshot: false,
      urlInspections: [],
      senderInspection: inspectSenderInfo(""),
      languageInfo: detectSubmissionLanguage(hindiScam),
      explanationLanguage: "en",
    }
  );

  assert.equal(scamValidated.redFlags[0].excerpt, "ओटीपी तुरंत साझा करें");
  assert.equal(scamValidated.redFlags[0].translatedExcerpt, "Share OTP immediately");
  assert.equal(scamValidated.translationCaveat, TRANSLATION_REVIEW_CAVEAT);
});
