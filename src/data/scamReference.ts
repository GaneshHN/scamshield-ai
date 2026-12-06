import { SampleScenario } from "../types";

/**
 * Built-in realistic sample scenarios (both malicious and legitimate controls)
 * so users can evaluate ScamShield AI without pasting personal messages.
 */
export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: "bank-smishing",
    label: "Urgent Bank Text",
    channel: "message",
    senderInfo: "+1 (833) 555-0194",
    content:
      "ALERT: Your Chase checking account has been temporarily locked due to an unauthorized $1,420.00 wire attempt. Verify your identity within 2 hours to avoid permanent closure: https://chase-security-verify.support-portal.xyz/login",
    description: "SMS impersonating a bank with a 2-hour lockout deadline and lookalike domain.",
  },
  {
    id: "fake-recruiter",
    label: "Remote Job Offer",
    channel: "email",
    senderInfo: "hr-talent@global-logistics-careers.online",
    subject: "Immediate Start: Remote Data Verification Specialist ($48/hr)",
    content:
      "Hello, we reviewed your profile and selected you for our Remote Order Processing role ($48/hr, flexible hours, no interview required). To finalize onboarding, reply with your full name, home address, and bank routing details for equipment setup. We will also send a $2,800 check to purchase your workstation from our approved vendor.",
    description: "Advance-fee check scam disguised as a high-paying remote job offer.",
  },
  {
    id: "lookalike-url",
    label: "Suspicious Login URL",
    channel: "url",
    content:
      "https://account-appleid.com.verify-session-8492.icu/signin?redirect=billing_update",
    description: "Stacked subdomain trick using a .icu domain to impersonate Apple ID.",
  },
  {
    id: "fake-giveaway",
    label: "Prize & Fee Offer",
    channel: "offer",
    senderInfo: "claims-desk@euromega-rewards.vip",
    subject: "Final Notice: Claim Your $2,500 Loyalty Grant",
    content:
      "Congratulations! Your email was randomly selected for a $2,500 customer appreciation grant. To release the funds instantly via Zelle or gift card verification, pay the $35 processing & anti-fraud fee within 24 hours at https://bit.ly/claim-grant-now.",
    description: "Too-good-to-be-true prize requiring an upfront processing fee and shortened link.",
  },
  {
    id: "legitimate-notice",
    label: "Legitimate Security Notice",
    channel: "email",
    senderInfo: "no-reply@accounts.google.com",
    subject: "Security alert: New sign-in on MacBook Pro",
    content:
      "A new sign-in to your Google Account was detected on macOS. If this was you, you do not need to do anything. If you don't recognize this activity, open your browser, go directly to myaccount.google.com, and review your recent security events.",
    description: "Normal account notification with no urgent payment demand or off-domain link.",
  },
  {
    id: "crypto-investment",
    label: "Crypto Return Offer",
    channel: "message",
    senderInfo: "@alex_wealth_mentor",
    content:
      "I made $18,400 last week using an automated AI USDT trading pool. Spots close tonight—deposit $500 minimum to our VIP wallet and keep this private until your first guaranteed 300% payout clears.",
    description: "Investment & cryptocurrency scam using guaranteed returns, scarcity, and secrecy.",
  },
  {
    id: "legit-promo",
    label: "Legitimate Newsletter",
    channel: "email",
    senderInfo: "news@store.example.com",
    subject: "Weekend Member Savings: 15% off select winter gear",
    content:
      "Hi there, our seasonal member event runs through Sunday. Browse eligible items anytime at https://store.example.com/seasonal-sale. No action is needed if you are not shopping right now, and you can manage email preferences in your account settings.",
    description: "Ordinary promotional email with a matching domain and no urgent credential or fee trap.",
  },
  {
    id: "hinglish-bank-kyc",
    label: "Hinglish KYC Scam",
    channel: "message",
    senderInfo: "+91 98000 11223",
    content:
      "Aapka SBI khata KYC update na hone ke karan turant band ho jayega. Abhi OTP bhejein ya https://sbi-kyc-update.xyz/verify par click karein.",
    description: "Code-mixed Hinglish banking KYC suspension scam with OTP lure.",
  },
  {
    id: "kannada-upi-scam",
    label: "Kannada UPI Scam",
    channel: "message",
    senderInfo: "+91 97000 44556",
    content:
      "ನಿಮ್ಮ UPI ಖಾತೆ verify ಮಾಡಿ ಇಲ್ಲದಿದ್ದರೆ ತಕ್ಷಣ block ಆಗುತ್ತದೆ. ರೂ 5000 cashback ಪಡೆಯಲು link ಕ್ಲಿಕ್ ಮಾಡಿ.",
    description: "Kannada-English mixed UPI cashback and account-block lure.",
  },
];

/** Educational pattern breakdown linking each social-engineering tactic to a testable scenario. */
export interface ScamTacticGuide {
  id: string;
  title: string;
  frequency: string;
  mechanism: string;
  telltaleSigns: string[];
  defenseHabit: string;
  /** Matches an entry ID in SAMPLE_SCENARIOS for one-click loading in the Analyzer. */
  linkedScenarioId: string;
}

/** Curated Scam Tactics Library entries rendered by TacticsLibrary.tsx. */
export const SCAM_TACTICS: ScamTacticGuide[] = [
  {
    id: "urgency-impersonation",
    title: "Manufactured Urgency & Account Lockouts",
    frequency: "High Prevalence · SMS & Email",
    mechanism:
      "Attackers impersonate banks, parcel carriers, or tax agencies and claim your account will be suspended or fined within hours. Panic overrides careful verification.",
    telltaleSigns: [
      "Artificial countdowns such as 'within 2 hours' or 'final notice today'",
      "Links pointing to external domains rather than the official brand website",
      "Generic greetings or missing account-specific reference numbers",
    ],
    defenseHabit:
      "Never use links inside urgent alerts. Open your bank or carrier app directly or dial the number printed on your physical card.",
    linkedScenarioId: "bank-smishing",
  },
  {
    id: "subdomain-homograph",
    title: "Subdomain Spoofing & Lookalike Domains",
    frequency: "High Prevalence · Websites & Links",
    mechanism:
      "Scammers place a trusted brand name in the subdomain (left of the real domain) or swap characters so a glance misreads the web address.",
    telltaleSigns: [
      "Trusted brand appears before extra dots or hyphens (e.g., appleid.com.verify-84.icu)",
      "Unfamiliar top-level domains such as .xyz, .icu, .vip, or .top for major brands",
      "Shortened URLs hiding the destination host until after you click",
    ],
    defenseHabit:
      "Read domains from right to left starting immediately before the first single slash. Only the final two segments form the true owner.",
    linkedScenarioId: "lookalike-url",
  },
  {
    id: "employment-check-trap",
    title: "Fake Job Offers & Equipment Check Scams",
    frequency: "Growing Threat · Email & Messaging",
    mechanism:
      "Fraudsters offer above-market remote pay with no live interview, then send a counterfeit check or payment and ask you to wire funds to a 'vendor'.",
    telltaleSigns: [
      "Instant hiring via text or email without video or phone interviews",
      "Requests to buy supplies from a specific vendor using a mailed or mobile-deposited check",
      "Unusually high hourly pay for vague data-entry or order-processing work",
    ],
    defenseHabit:
      "Legitimate employers never ask new hires to deposit checks and send money onward. Wait weeks for checks to truly clear, or decline entirely.",
    linkedScenarioId: "fake-recruiter",
  },
  {
    id: "advance-fee-offers",
    title: "Prize Giveaways & Advance-Fee Traps",
    frequency: "Common Threat · Social & Email",
    mechanism:
      "You are told you won a grant, refund, or luxury discount, but must first pay a small 'clearance', 'shipping', or 'verification' fee via irreversible methods.",
    telltaleSigns: [
      "Unexpected winnings from contests or loyalty programs you never entered",
      "Requests for gift cards, crypto, wire transfers, or peer-to-peer payment apps",
      "Small upfront fee required to unlock a much larger payout",
    ],
    defenseHabit:
      "Real prizes and tax refunds never require an upfront payment or gift card to release funds.",
    linkedScenarioId: "fake-giveaway",
  },
  {
    id: "off-platform-marketplace",
    title: "Marketplace Off-Platform Redirection",
    frequency: "Common Threat · Resale & Rentals",
    mechanism:
      "Buyers or sellers push you to leave the protected marketplace chat for WhatsApp, SMS, or external 'escrow' links where buyer protection no longer applies.",
    telltaleSigns: [
      "Insistence on communicating or paying outside the official marketplace app",
      "Fake payment confirmation screenshots claiming funds are 'on hold'",
      "Overpayment excuses asking you to refund the difference",
    ],
    defenseHabit:
      "Keep all messages and payments strictly inside the official platform so dispute protections remain valid.",
    linkedScenarioId: "fake-giveaway",
  },
  {
    id: "authority-tech-support",
    title: "Tech Support & Social Engineering Pretexts",
    frequency: "Targeted Threat · Pop-ups & Calls",
    mechanism:
      "Fake virus warnings or IT support messages instruct you to call a toll-free number or install remote-access software so scammers can harvest banking sessions.",
    telltaleSigns: [
      "Full-screen browser alerts claiming your device is infected or locked",
      "Requests to install remote desktop tools like AnyDesk or TeamViewer for refunds",
      "Demands for secrecy ('do not tell your bank branch why you are withdrawing')",
    ],
    defenseHabit:
      "Close the browser tab (or force-quit the browser) and never grant remote screen access to unsolicited callers.",
    linkedScenarioId: "bank-smishing",
  },
];
