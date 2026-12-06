/**
 * Multilingual & Code-Mixed Language Detection for ScamShield AI (VerityCheck).
 *
 * Supports English, Hindi (Devanagari + Hinglish), Kannada (+ Kannada-English),
 * Tamil (+ Tamil-English), and Telugu (+ Telugu-English).
 * Never assumes a message is pure English merely because English words such as
 * "OTP", "KYC", "UPI", or "bank" appear in the text.
 */

import type {
  ConfidenceLevel,
  InputLanguagePreference,
  LanguageDetectionResult,
  SupportedLanguageCode,
} from "../src/types.ts";

export const LANGUAGE_DISPLAY_NAMES: Record<SupportedLanguageCode, string> = {
  en: "English",
  hi: "Hindi",
  kn: "Kannada",
  ta: "Tamil",
  te: "Telugu",
};

export const TRANSLATION_REVIEW_CAVEAT =
  "AI-generated translations and localized safety explanations are provided for clarity; for high-stakes financial or legal decisions, ask a trusted native speaker or official support desk to review.";

const SCRIPT_PATTERNS: Array<{
  code: SupportedLanguageCode;
  scriptName: string;
  displayName: string;
  mixedName: string;
  regex: RegExp;
}> = [
  {
    code: "hi",
    scriptName: "Devanagari",
    displayName: "Hindi",
    mixedName: "Hinglish (Hindi-English)",
    regex: /[\u0900-\u097F]/g,
  },
  {
    code: "kn",
    scriptName: "Kannada",
    displayName: "Kannada",
    mixedName: "Kannada-English",
    regex: /[\u0C80-\u0CFF]/g,
  },
  {
    code: "ta",
    scriptName: "Tamil",
    displayName: "Tamil",
    mixedName: "Tamil-English",
    regex: /[\u0B80-\u0BFF]/g,
  },
  {
    code: "te",
    scriptName: "Telugu",
    displayName: "Telugu",
    mixedName: "Telugu-English",
    regex: /[\u0C00-\u0C7F]/g,
  },
];

const ROMANIZED_LEXICONS: Record<
  Exclude<SupportedLanguageCode, "en">,
  { mixedName: string; markers: string[]; scamTerms: string[] }
> = {
  hi: {
    mixedName: "Hinglish (Hindi-English)",
    markers: [
      "aapka",
      "aapki",
      "aapke",
      "turant",
      "khata",
      "karein",
      "karen",
      "bhejein",
      "bhejo",
      "paise",
      "paisa",
      "inaam",
      "inam",
      "jeete",
      "jeeto",
      "band",
      "jayega",
      "abhi",
      "naukri",
      "kamaye",
      "kamayein",
      "baithe",
      "kijiye",
      "bataiye",
      "bataye",
      "sampark",
      "kripya",
      "jaldi",
      "apna",
      "nahi",
      "hai",
      "mein",
      "ho",
    ],
    scamTerms: ["turant", "khata band", "inaam", "kamaye", "naukri", "bhejein", "kyc"],
  },
  kn: {
    mixedName: "Kannada-English",
    markers: [
      "nimma",
      "khate",
      "maadi",
      "madi",
      "kalisi",
      "kalsi",
      "hana",
      "taksna",
      "takshana",
      "bandh",
      "agutte",
      "aagutte",
      "kelasa",
      "geluviri",
      "kodi",
      "tappade",
      "bega",
      "dayavittu",
      "nimage",
      "sigutte",
      "illa",
      "andre",
    ],
    scamTerms: ["nimma khate", "hana", "kelasa", "taksna", "bandh", "geluviri"],
  },
  ta: {
    mixedName: "Tamil-English",
    markers: [
      "ungal",
      "kanakku",
      "udane",
      "pannunga",
      "anuppunga",
      "panam",
      "velai",
      "parisugal",
      "parisu",
      "mudakkapadum",
      "kaasu",
      "thodarbu",
      "ippove",
      "kattanam",
      "seiyungal",
      "kidaikkum",
      "illai",
      "endral",
      "sollunga",
    ],
    scamTerms: ["udane", "mudakkapadum", "panam", "velai", "parisu", "kattanam"],
  },
  te: {
    mixedName: "Telugu-English",
    markers: [
      "mee",
      "khata",
      "cheyandi",
      "pampandi",
      "dabbulu",
      "udyoga",
      "udyogam",
      "geluchukondi",
      "ventane",
      "avuthundi",
      "ivvandi",
      "ipude",
      "ippude",
      "sampadinchandi",
      "block avuthundi",
      "lekapothe",
      "cheppandi",
      "kavali",
    ],
    scamTerms: ["ventane", "avuthundi", "dabbulu", "udyoga", "geluchukondi", "cheyandi"],
  },
};

const NATIVE_SCAM_KEYWORDS: string[] = [
  // Hindi
  "ओटीपी",
  "केवाईसी",
  "खाता",
  "तुरंत",
  "बंद",
  "इनाम",
  "लॉटरी",
  "नौकरी",
  "निवेश",
  "पैसे",
  "लिंक",
  // Kannada
  "ಒಟಿಪಿ",
  "ಕೆವೈಸಿ",
  "ಖಾತೆ",
  "ತಕ್ಷಣ",
  "ಹಣ",
  "ಕೆಲಸ",
  "ಬಹುಮಾನ",
  "ಯುಪಿಐ",
  // Tamil
  "ஓடிபி",
  "கேஒய்சி",
  "கணக்கு",
  "உடனே",
  "பணம்",
  "வேலை",
  "பரிசு",
  "முடக்கப்படும்",
  // Telugu
  "ఓటీపీ",
  "కేవైసీ",
  "ఖాతా",
  "వెంటనే",
  "డబ్బు",
  "ఉద్యోగం",
  "బహుమతి",
];

function stripUrlsAndNumbers(text: string): string {
  return text
    .replace(/https?:\/\/\S+/gi, " ")
    .replace(/[0-9+.,:/@#_-]+/g, " ");
}

/**
 * Automatically identifies the language of a submission across English, Hindi,
 * Kannada, Tamil, Telugu, and Romanized/script-mixed Indian languages.
 */
export function detectSubmissionLanguage(
  text: string,
  hint: InputLanguagePreference = "auto"
): LanguageDetectionResult {
  const cleaned = stripUrlsAndNumbers(text);
  const latinMatches = cleaned.match(/[A-Za-z]{2,}/g) ?? [];
  const latinWordCount = latinMatches.length;
  const lowerTokens = latinMatches.map((w) => w.toLowerCase());
  const lowerFull = cleaned.toLowerCase();

  const scriptHits: Array<{
    code: SupportedLanguageCode;
    scriptName: string;
    displayName: string;
    mixedName: string;
    count: number;
  }> = [];

  for (const sp of SCRIPT_PATTERNS) {
    const matches = cleaned.match(sp.regex);
    if (matches && matches.length > 0) {
      scriptHits.push({
        code: sp.code,
        scriptName: sp.scriptName,
        displayName: sp.displayName,
        mixedName: sp.mixedName,
        count: matches.length,
      });
    }
  }

  const regionalScamTermsFound = NATIVE_SCAM_KEYWORDS.filter((kw) =>
    text.includes(kw)
  );

  // Also check Romanized regional markers + scam terms
  const romanizedScores: Array<{
    code: Exclude<SupportedLanguageCode, "en">;
    mixedName: string;
    hits: string[];
    scamHits: string[];
  }> = [];

  for (const [code, cfg] of Object.entries(ROMANIZED_LEXICONS) as Array<
    [
      Exclude<SupportedLanguageCode, "en">,
      (typeof ROMANIZED_LEXICONS)["hi"],
    ]
  >) {
    const hits = cfg.markers.filter((m) => lowerTokens.includes(m));
    const scamHits = cfg.scamTerms.filter((t) => lowerFull.includes(t));
    if (hits.length > 0 || scamHits.length > 0) {
      romanizedScores.push({
        code,
        mixedName: cfg.mixedName,
        hits: Array.from(new Set(hits)),
        scamHits,
      });
    }
  }

  for (const r of romanizedScores) {
    for (const st of r.scamHits) {
      if (!regionalScamTermsFound.includes(st)) {
        regionalScamTermsFound.push(st);
      }
    }
  }

  const scriptsObserved: string[] = scriptHits.map((s) => s.scriptName);
  if (latinWordCount > 0) {
    scriptsObserved.push("Latin");
  }

  // Case 1: One or more Indic scripts detected
  if (scriptHits.length > 0) {
    scriptHits.sort((a, b) => b.count - a.count);
    const primary = scriptHits[0];
    const multipleIndicScripts = scriptHits.length > 1;
    const hasMeaningfulEnglishWords = latinWordCount >= 2;
    const isMixedLanguage = multipleIndicScripts || hasMeaningfulEnglishWords;

    const detectedLanguage = multipleIndicScripts
      ? "Mixed / Multilingual"
      : hasMeaningfulEnglishWords
        ? primary.mixedName
        : primary.displayName;

    const confidence: ConfidenceLevel =
      primary.count >= 12 ? "High" : primary.count >= 4 ? "Medium" : "Low";

    return {
      detectedLanguage,
      primaryLanguageCode: primary.code,
      confidence,
      isMixedLanguage,
      scriptsObserved,
      regionalScamTermsFound,
    };
  }

  // Case 2: Purely Latin script — check Romanized Indian language markers first
  // so Hinglish / Kannada-English / Tamil-English / Telugu-English aren't mislabeled English.
  if (romanizedScores.length > 0) {
    romanizedScores.sort(
      (a, b) =>
        b.hits.length + b.scamHits.length * 2 - (a.hits.length + a.scamHits.length * 2)
    );
    const top = romanizedScores[0];
    if (top.hits.length >= 2 || (top.hits.length >= 1 && top.scamHits.length >= 1)) {
      const confidence: ConfidenceLevel =
        top.hits.length >= 4 ? "High" : top.hits.length >= 2 ? "Medium" : "Low";
      return {
        detectedLanguage: top.mixedName,
        primaryLanguageCode: top.code,
        confidence,
        isMixedLanguage: true,
        scriptsObserved: ["Latin (Code-Mixed)"],
        regionalScamTermsFound,
      };
    }
  }

  // Case 3: Honor explicit user hint if text is very sparse/ambiguous
  if (hint !== "auto" && hint !== "en") {
    return {
      detectedLanguage: LANGUAGE_DISPLAY_NAMES[hint],
      primaryLanguageCode: hint,
      confidence: "Medium",
      isMixedLanguage: latinWordCount > 0,
      scriptsObserved: scriptsObserved.length > 0 ? scriptsObserved : ["Latin"],
      regionalScamTermsFound,
    };
  }

  // Case 4: English (or sparse text)
  return {
    detectedLanguage: "English",
    primaryLanguageCode: "en",
    confidence: latinWordCount >= 5 ? "High" : latinWordCount >= 2 ? "Medium" : "Low",
    isMixedLanguage: false,
    scriptsObserved: scriptsObserved.length > 0 ? scriptsObserved : ["Latin"],
    regionalScamTermsFound,
  };
}

export function normalizeSupportedLanguage(
  value: unknown,
  fallback: SupportedLanguageCode = "en"
): SupportedLanguageCode {
  if (
    value === "en" ||
    value === "hi" ||
    value === "kn" ||
    value === "ta" ||
    value === "te"
  ) {
    return value;
  }
  return fallback;
}

export function normalizeInputLanguagePreference(
  value: unknown
): InputLanguagePreference {
  if (value === "auto") return "auto";
  return normalizeSupportedLanguage(value, "en") === value
    ? (value as InputLanguagePreference)
    : "auto";
}
