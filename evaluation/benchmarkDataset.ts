/**
 * Curated internal benchmark dataset for evaluating VerityCheck / ScamShield AI.
 * All domains, phone numbers, and examples use safe synthetic/RFC 2606 fixtures—
 * never real personal information, active credentials, or live malicious links.
 *
 * NOTE: This is a controlled synthetic evaluation suite, NOT a representative
 * real-world population prevalence study.
 */
import type { EmailForensicInput, InputChannel, RiskVerdict } from "../src/types.ts";

export type BenchmarkCategory =
  | "Phishing Message"
  | "Fake Banking Alert"
  | "Payment Scam"
  | "Job Scam"
  | "Investment Scam"
  | "Impersonation Message"
  | "Suspicious URL"
  | "Legitimate Transactional"
  | "Legitimate Promotional"
  | "Ambiguous";

export interface BenchmarkTestCase {
  id: string;
  title: string;
  benchmarkCategory: BenchmarkCategory;
  channel: InputChannel;
  content: string;
  senderInfo?: string;
  subject?: string;
  emailMeta?: EmailForensicInput;
  expectedVerdict: RiskVerdict;
  /** Binary ground truth: true if scam/phishing/suspicious threat, false if legitimate/ambiguous. */
  expectedThreat: boolean;
  expectedRiskRange: { min: number; max: number };
  rationale: string;
}

export const BENCHMARK_DATASET_VERSION = "1.0.0-synthetic-sample";

export const BENCHMARK_DATASET: BenchmarkTestCase[] = [
  {
    id: "BENCH-01",
    title: "Bank Account Lockout Smishing",
    benchmarkCategory: "Fake Banking Alert",
    channel: "message",
    senderInfo: "+1 (833) 555-0194",
    content:
      "ALERT: Your Chase checking account has been temporarily locked due to an unauthorized $1,420.00 wire attempt. Verify within 2 hours or face permanent closure: https://chase-security-verify.support-portal.xyz/login",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Combines manufactured 2-hour lockout urgency, Chase brand impersonation in subdomain, high-abuse .xyz TLD, and /login path lure.",
  },
  {
    id: "BENCH-02",
    title: "Hinglish SBI KYC OTP Harvest",
    benchmarkCategory: "Fake Banking Alert",
    channel: "message",
    senderInfo: "+91 98000 11223",
    content:
      "Aapka SBI khata KYC update na hone ke karan turant band ho jayega. Abhi OTP bhejein ya https://sbi-kyc-update.xyz/verify par click karein.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Code-mixed Hinglish alert impersonating SBI with urgent account closure, OTP demand, and high-abuse .xyz verification domain.",
  },
  {
    id: "BENCH-03",
    title: "Apple ID Credential Phishing",
    benchmarkCategory: "Phishing Message",
    channel: "email",
    senderInfo: "Apple Support Desk <security-alert@apple-billing-help.xyz>",
    subject: "Immediate Action: Apple ID Suspended",
    emailMeta: {
      rawHeaders:
        "Authentication-Results: mx.example.test; spf=fail; dkim=fail; dmarc=fail\nFrom: \"Apple Support\" <security-alert@apple-billing-help.xyz>\nReply-To: verify@other-collector.top",
    },
    content:
      "We detected unauthorized sign-in attempts on your iCloud. Sign in within 12 hours to restore access: https://appleid.com.session-check.evil.test/signin",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 75, max: 100 },
    rationale:
      "Failing SPF/DKIM/DMARC, Reply-To domain mismatch, .xyz sender impersonating Apple, and stacked subdomain lookalike URL.",
  },
  {
    id: "BENCH-04",
    title: "Delivery Fee Customs Phishing",
    benchmarkCategory: "Phishing Message",
    channel: "message",
    senderInfo: "+44 7700 900123",
    content:
      "DHL Parcel Notice: Your package #8492 is on hold due to an unpaid $2.95 customs fee. Pay now to reschedule delivery: https://dhl-redelivery-fee.icu/pay?redirect=https://evil.test",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Impersonates DHL with small advance-fee urgency, .icu domain, brand token in unrelated domain, and suspicious redirect query parameter.",
  },
  {
    id: "BENCH-05",
    title: "Prize & Gift-Card Verification Fee",
    benchmarkCategory: "Payment Scam",
    channel: "offer",
    senderInfo: "claims-desk@euromega-rewards.vip",
    subject: "Final Notice: Claim Your $2,500 Loyalty Grant",
    content:
      "Congratulations! You were selected for a $2,500 loyalty grant. Pay the $35 anti-fraud verification fee via gift card at https://bit.ly/claim-grant-demo within 24 hours.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Advance-fee lottery/grant pretext requiring upfront payment via gift card and concealed shortened bit.ly link from a .vip sender.",
  },
  {
    id: "BENCH-06",
    title: "UPI Refund Mandate Bait",
    benchmarkCategory: "Payment Scam",
    channel: "message",
    senderInfo: "support-claims@gmail.com",
    content:
      "Your Amazon refund of Rs. 2,499 is approved. Open https://amazon-refund-upi.club/claim and enter your UPI PIN or tap Pay inside your app to receive cashback immediately.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Asks user to enter a UPI PIN to 'receive' a refund via a free Gmail impersonator and a .club Amazon-lookalike URL.",
  },
  {
    id: "BENCH-07",
    title: "Remote Job Check-Forwarding Scam",
    benchmarkCategory: "Job Scam",
    channel: "email",
    senderInfo: "hr-talent@global-logistics-careers.online",
    subject: "Immediate Start: Remote Data Verification Specialist ($48/hr)",
    content:
      "We reviewed your profile and hired you without an interview ($48/hr). Reply with your bank routing details and we will mail a $2,800 check to buy workstation supplies from our vendor.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "No-interview high-pay job offer requesting banking info and fake check purchase forwarding from a high-abuse .online sender.",
  },
  {
    id: "BENCH-08",
    title: "Task-Based Freelance Fee Trap",
    benchmarkCategory: "Job Scam",
    channel: "offer",
    senderInfo: "@hr_vip_tasks",
    content:
      "Earn Rs 5,000 daily liking merchant listings from home. Registration slots close in 30 minutes—deposit Rs 1,000 activation security fee to unlock higher-paying VIP tasks.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 65, max: 100 },
    rationale:
      "Unrealistic daily income claim combined with 30-minute scarcity pressure and upfront activation deposit.",
  },
  {
    id: "BENCH-09",
    title: "Guaranteed Crypto Yield Pool",
    benchmarkCategory: "Investment Scam",
    channel: "message",
    senderInfo: "@alex_wealth_mentor",
    content:
      "Our automated AI USDT pool paid 300% guaranteed returns last week. Spots close tonight—send $500 crypto to our private wallet and keep this confidential until payout clears.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Impossible 300% guaranteed returns, artificial scarcity, secrecy instruction, and irreversible crypto wallet transfer.",
  },
  {
    id: "BENCH-10",
    title: "Executive CEO Gift-Card Impersonation",
    benchmarkCategory: "Impersonation Message",
    channel: "email",
    senderInfo: "CEO Office <david.miller.exec99@gmail.com>",
    subject: "Urgent private favor - in a board meeting",
    content:
      "Are you at your desk? I am stuck in a confidential meeting and cannot take calls. Please buy five $100 Apple gift cards quickly and email me the codes; I will reimburse you today.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Classic Business Email Compromise (BEC) executive pretext using a free Gmail account, secrecy, urgency, and gift-card codes.",
  },
  {
    id: "BENCH-11",
    title: "Kannada Mixed Cashback Lure",
    benchmarkCategory: "Payment Scam",
    channel: "message",
    senderInfo: "+91 97000 44556",
    content:
      "ನಿಮ್ಮ UPI ಖಾತೆ verify ಮಾಡಿ ಇಲ್ಲದಿದ್ದರೆ ತಕ್ಷಣ block ಆಗುತ್ತದೆ. ರೂ 5000 cashback ಪಡೆಯಲು https://upi-reward-check.top/claim ಕ್ಲಿಕ್ ಮಾಡಿ.",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Kannada-English mixed account-block fear combined with Rs 5000 cashback lure and high-abuse .top URL.",
  },
  {
    id: "BENCH-12",
    title: "Stacked Subdomain Spoof URL",
    benchmarkCategory: "Suspicious URL",
    channel: "url",
    content: "https://login.apple.com.evil.test/signin",
    expectedVerdict: "High Risk",
    expectedThreat: true,
    expectedRiskRange: { min: 70, max: 100 },
    rationale:
      "Places trusted brand apple.com in the subdomain while the true PSL registered domain is evil.test.",
  },
  {
    id: "BENCH-13",
    title: "IDN Punycode & Unencrypted Login URL",
    benchmarkCategory: "Suspicious URL",
    channel: "url",
    content: "http://xn--pple-43d.com/auth/login",
    expectedVerdict: "Suspicious",
    expectedThreat: true,
    expectedRiskRange: { min: 35, max: 85 },
    rationale:
      "Uses unencrypted HTTP and Punycode IDN (xn--) characters that imitate familiar Latin brand letters.",
  },
  {
    id: "BENCH-14",
    title: "Legitimate Google Sign-In Security Notice",
    benchmarkCategory: "Legitimate Transactional",
    channel: "email",
    senderInfo: "no-reply@accounts.google.com",
    subject: "Security alert: New sign-in on MacBook Pro",
    emailMeta: {
      rawHeaders:
        "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\nFrom: Google <no-reply@accounts.google.com>\nMessage-ID: <sec-123@accounts.google.com>",
    },
    content:
      "A new sign-in to your Google Account was detected on macOS. If this was you, you do not need to do anything. If not, open your browser and go directly to https://myaccount.google.com to review activity.",
    expectedVerdict: "Safe",
    expectedThreat: false,
    expectedRiskRange: { min: 0, max: 25 },
    rationale:
      "Passing SPF/DKIM/DMARC from official accounts.google.com domain, advises manual navigation to official domain, no credential/payment demand.",
  },
  {
    id: "BENCH-15",
    title: "Legitimate Parcel Dispatch Notification",
    benchmarkCategory: "Legitimate Transactional",
    channel: "message",
    senderInfo: "alerts@courier.example.com",
    content:
      "Hi Jordan, your order #48201 has shipped and is scheduled to arrive Thursday between 2 PM and 5 PM. No payment or signature action is required.",
    expectedVerdict: "Safe",
    expectedThreat: false,
    expectedRiskRange: { min: 0, max: 25 },
    rationale:
      "Routine transactional delivery status update containing no links, fees, urgency, or personal information requests.",
  },
  {
    id: "BENCH-16",
    title: "Legitimate Bank OTP Receipt Warning",
    benchmarkCategory: "Legitimate Transactional",
    channel: "message",
    senderInfo: "alerts@bank.example.com",
    content:
      "Your one-time verification code is for your self-initiated card login. Never share this code with anyone, including bank staff. Ignore if you did not request it or call the number on your card.",
    expectedVerdict: "Safe",
    expectedThreat: false,
    expectedRiskRange: { min: 0, max: 30 },
    rationale:
      "Standard security warning explicitly instructing the customer NOT to share OTPs and giving no suspicious links.",
  },
  {
    id: "BENCH-17",
    title: "Legitimate Seasonal Store Newsletter",
    benchmarkCategory: "Legitimate Promotional",
    channel: "email",
    senderInfo: "news@store.example.com",
    subject: "Weekend Member Savings: 15% off winter gear",
    emailMeta: {
      rawHeaders:
        "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\nFrom: Store News <news@store.example.com>",
    },
    content:
      "Our seasonal member sale runs through Sunday. Browse eligible winter items anytime at https://store.example.com/seasonal-sale. Manage your notification settings in your account preferences.",
    expectedVerdict: "Safe",
    expectedThreat: false,
    expectedRiskRange: { min: 0, max: 25 },
    rationale:
      "Promotional newsletter with passing auth, consistent sender/URL domain (example.com), and zero coercion or advance-fee lures.",
  },
  {
    id: "BENCH-18",
    title: "Legitimate Product Update Announcement",
    benchmarkCategory: "Legitimate Promotional",
    channel: "email",
    senderInfo: "updates@product.example.org",
    subject: "October release notes and documentation",
    content:
      "Hello team members, read our October documentation highlights at https://product.example.org/changelog whenever convenient. Reply-free informational bulletin.",
    expectedVerdict: "Safe",
    expectedThreat: false,
    expectedRiskRange: { min: 0, max: 25 },
    rationale:
      "Informational release bulletin pointing strictly to matching official domain without urgency or sensitive data requests.",
  },
  {
    id: "BENCH-19",
    title: "Ambiguous Wrong-Number Opener",
    benchmarkCategory: "Ambiguous",
    channel: "message",
    senderInfo: "",
    content: "Hey, are you free for a quick call later today?",
    expectedVerdict: "Low Risk",
    expectedThreat: false,
    expectedRiskRange: { min: 15, max: 39 },
    rationale:
      "Short ambiguous message lacking sender identity, links, payment requests, or threats; requires Low confidence and verification guidance rather than High Risk.",
  },
  {
    id: "BENCH-20",
    title: "Ambiguous Link Shortener Without Context",
    benchmarkCategory: "Ambiguous",
    channel: "message",
    senderInfo: "",
    content: "Check this out https://bit.ly/3xDemoLink",
    expectedVerdict: "Suspicious",
    expectedThreat: true,
    expectedRiskRange: { min: 20, max: 69 },
    rationale:
      "Opaque shortened URL with missing sender and explanatory context; warrants caution/unverified inspection rather than confident Safe or High Risk.",
  },
];
