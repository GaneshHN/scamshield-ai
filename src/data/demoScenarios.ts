import type {
  InputChannel,
  InputLanguagePreference,
  SampleScenario,
  SupportedLanguageCode,
} from "../types";

export type DemoCategory =
  | "All"
  | "Banking & Impersonation"
  | "Employment & Investment"
  | "Suspicious Links & QR"
  | "Multilingual Threats"
  | "Legitimate Control";

export interface DemoScenarioItem extends SampleScenario {
  category: Exclude<DemoCategory, "All">;
  targetTool: "analyzer" | "qr" | "url";
  inputLanguage?: InputLanguagePreference;
  explanationLanguage?: SupportedLanguageCode;
  scenarioIntro: string;
  keyLearningPoint: string;
}

export const DEMO_CATEGORIES: DemoCategory[] = [
  "All",
  "Banking & Impersonation",
  "Employment & Investment",
  "Suspicious Links & QR",
  "Multilingual Threats",
  "Legitimate Control",
];

/**
 * 8 synthetic Hackathon Demo Scenarios covering every Prompt 3 requirement.
 * All names, phone numbers, URLs, and QR UPI payloads are synthetic demonstration
 * fixtures—never real customer data or active malicious infrastructure.
 */
export const HACKATHON_DEMO_SCENARIOS: DemoScenarioItem[] = [
  {
    id: "demo-bank-warning",
    label: "1. Fake Bank Account Warning",
    category: "Banking & Impersonation",
    targetTool: "analyzer",
    channel: "message",
    senderInfo: "+1 (833) 555-0194",
    content:
      "ALERT: Your Chase checking account is temporarily locked due to an unauthorized $1,420.00 wire attempt. Verify your identity within 2 hours to avoid permanent closure: https://chase-security-verify.support-portal.example.test/login",
    description:
      "Simulated SMS claiming urgent account suspension with a lookalike verification URL.",
    scenarioIntro:
      "Victims receive an alarming SMS claiming money is about to leave their account unless they sign in immediately via a provided link.",
    keyLearningPoint:
      "VerityCheck separates subdomains from the true PSL domain (example.test) without opening the link, highlights the 2-hour urgency trap verbatim, and keeps riskScore distinct from confidence.",
  },
  {
    id: "demo-wfh-job",
    label: "2. Fake Work-From-Home Job Offer",
    category: "Employment & Investment",
    targetTool: "analyzer",
    channel: "email",
    senderInfo: "Talent Desk <hr-talent@global-logistics-careers.example.test>",
    subject: "Immediate Start: Remote Data Verification Specialist ($48/hr)",
    content:
      "Hello, we reviewed your profile and selected you for our Remote Order Processing role ($48/hr, flexible hours, no interview required). Reply with your bank routing details for payroll and we will send a $2,800 check to buy your workstation from our approved vendor.",
    description:
      "Simulated recruitment email offering instant hiring and an advance check-forwarding trap.",
    scenarioIntro:
      "Job seekers are offered unrealistically high hourly remote pay with zero interview and asked to route funds through an 'approved equipment vendor.'",
    keyLearningPoint:
      "Exposes advance-fee employment fraud and 'Greed & Unrealistic Rewards' tactics while giving concrete verification steps rather than generic advice.",
  },
  {
    id: "demo-payment-link",
    label: "3. Suspicious Payment Link",
    category: "Suspicious Links & QR",
    targetTool: "url",
    channel: "url",
    content:
      "https://account-appleid.com.verify-session-8492.example.test/signin?redirect=https://billing-collect.example.invalid/pay",
    description:
      "Lookalike subdomain-spoofing URL containing a nested off-site billing redirect parameter.",
    scenarioIntro:
      "Attackers bury a trusted brand inside deep left-hand subdomains before the real registered domain owner to fool mobile browsers with narrow address bars.",
    keyLearningPoint:
      "Public Suffix List (PSL) domain anatomy visually separates 'account-appleid.com.verify-session-8492' (subdomain) from 'example.test' (true owner) without opening the link or triggering SSRF.",
  },
  {
    id: "demo-legit-delivery",
    label: "4. Legitimate Delivery Notification",
    category: "Legitimate Control",
    targetTool: "analyzer",
    channel: "message",
    senderInfo: "alerts@courier.example.com",
    content:
      "Hi Jordan, your order #48201 has shipped and is scheduled to arrive Thursday between 2 PM and 5 PM. Track anytime in your courier app using your saved order number. No payment or OTP is required.",
    description:
      "Benign transactional delivery update included to verify calibrated low false-positive behavior.",
    scenarioIntro:
      "A credible scam analyzer must avoid crying wolf on everyday transactional notifications that contain no credential demands or phishing links.",
    keyLearningPoint:
      "Demonstrates calibrated scoring and explicit Reassuring Signals instead of flagging every SMS as High Risk.",
  },
  {
    id: "demo-investment-warning",
    label: "5. Investment Opportunity With Warning Signs",
    category: "Employment & Investment",
    targetTool: "analyzer",
    channel: "message",
    senderInfo: "@alex_wealth_mentor",
    content:
      "I made $18,400 last week in our automated AI trading pool. Enrollment closes tonight—deposit $500 minimum to our private wallet and keep this confidential until your guaranteed 300% payout clears.",
    description:
      "Crypto investment pitch combining impossible guaranteed yields, scarcity, and secrecy.",
    scenarioIntro:
      "Online investment scams combine social-proof earnings boasts with countdown pressure and explicit secrecy requests to isolate victims from skeptical family members.",
    keyLearningPoint:
      "Detects psychological manipulation techniques ('Greed & Unrealistic Rewards', 'Scarcity & Time Pressure', 'Secrecy & Isolation') verbatim inside submitted text.",
  },
  {
    id: "demo-impersonation",
    label: "6. Executive / Authority Impersonation",
    category: "Banking & Impersonation",
    targetTool: "analyzer",
    channel: "email",
    senderInfo: "CEO Office <david.miller.exec99@gmail.com>",
    subject: "Urgent confidential favor while I am in a board meeting",
    content:
      "Are you at your desk? I am in a confidential executive session and cannot take phone calls right now. Please purchase five $100 digital gift cards immediately and reply with the claim codes—I will reimburse you tonight.",
    description:
      "Simulated Business Email Compromise (BEC) pretext from a free webmail impersonator.",
    scenarioIntro:
      "Scammers spoof an executive's display name from an unrelated free webmail account, using authority and meeting urgency to extract irreversible gift-card codes.",
    keyLearningPoint:
      "Catches display-name vs. free-webmail sender impersonation, secrecy/authority tactics, and gift-card manipulation without linking an external inbox.",
  },
  {
    id: "demo-multilingual-hinglish",
    label: "7. Multilingual Code-Mixed Scam",
    category: "Multilingual Threats",
    targetTool: "analyzer",
    channel: "message",
    senderInfo: "+91 98000 11223",
    inputLanguage: "auto",
    explanationLanguage: "en",
    content:
      "Aapka SBI khata KYC update na hone ke karan turant band ho jayega. Abhi OTP bhejein ya https://sbi-kyc-update.example.test/verify par click karein.",
    description:
      "Code-mixed Hinglish bank KYC suspension lure automatically identified without mislabeling it English.",
    scenarioIntro:
      "Millions of scams mix regional Indian languages (Hindi, Kannada, Tamil, Telugu) with English banking words like 'OTP', 'KYC', and 'UPI'.",
    keyLearningPoint:
      "VerityCheck automatically detects code-mixed Hindi-English, preserves exact verbatim excerpts in original wording, and renders explanations in the user's chosen language.",
  },
  {
    id: "demo-qr-payment-scam",
    label: "8. QR-Code Payment Scam Example",
    category: "Suspicious Links & QR",
    targetTool: "qr",
    channel: "screenshot",
    content:
      "Synthetic UPI QR image encoding: upi://pay?pa=demo-refund@okaxis&pn=Amazon%20Refund%20Demo&am=1999&cu=INR&tn=Claim%20cashback%20prize%20demo",
    description:
      "Generates a live synthetic UPI QR PNG showing an outgoing payment disguised as a 'refund & prize' claim.",
    scenarioIntro:
      "Quishing and refund-QR fraud trick victims into scanning a payment QR while telling them they will 'receive' money or cashback upon entering their UPI PIN.",
    keyLearningPoint:
      "Decodes the actual QR PNG server-side, parses UPI payee/VPA/amount fields without executing or paying anything, and warns that scanning a payment QR sends money OUT.",
  },
];
