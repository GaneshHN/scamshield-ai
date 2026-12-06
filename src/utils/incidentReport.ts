import type {
  IncidentInput,
  IncidentResponsePlan,
  IncidentType,
} from "../types";

export const INCIDENT_OPTION_CARDS: Array<{
  id: IncidentType;
  label: string;
  hint: string;
}> = [
  {
    id: "clicked_link",
    label: "I clicked a suspicious link.",
    hint: "Opened a URL from an SMS, email, DM, or pop-up",
  },
  {
    id: "entered_password",
    label: "I entered my password.",
    hint: "Typed login credentials on a suspicious form or site",
  },
  {
    id: "shared_otp",
    label: "I shared an OTP.",
    hint: "Read, forwarded, or entered a one-time verification code",
  },
  {
    id: "shared_banking",
    label: "I shared banking details.",
    hint: "Shared card details, UPI PIN/mandate, or bank account info",
  },
  {
    id: "transferred_money",
    label: "I transferred money.",
    hint: "Sent funds via UPI, bank transfer, card, crypto, or gift card",
  },
  {
    id: "installed_app",
    label: "I installed an unknown application.",
    hint: "Downloaded an APK, installer, or remote-support tool",
  },
  {
    id: "shared_screen",
    label: "I shared screen access.",
    hint: "Allowed someone to view or control your phone or computer",
  },
  {
    id: "shared_documents",
    label: "I shared personal documents.",
    hint: "Sent ID cards, passport, Aadhaar/PAN, driver's license, or selfies",
  },
  {
    id: "blackmail_threat",
    label: "Someone is threatening or blackmailing me.",
    hint: "Experiencing extortion, legal threats, or coercion to pay",
  },
  {
    id: "unsure",
    label: "I am not sure what happened.",
    hint: "Something feels wrong and you want help checking safely",
  },
];

/**
 * Redacts accidental credit card / account numbers or explicit OTP/PIN values
 * before displaying or copying the plain-text incident summary.
 */
export function redactSecretsForReport(text: string): string {
  if (!text) return "";
  return text
    .replace(/\b(?:\d[ -]*?){13,19}\b/g, "[REDACTED-NUMBER]")
    .replace(
      /\b(otp|pin|cvv|passcode|password)\s*[:=\-]?\s*[a-zA-Z0-9!@#$%^&*._-]{3,24}\b/gi,
      "$1: [REDACTED]"
    );
}

/**
 * Formats a structured, secret-free plain-text incident summary suitable for
 * sharing with a bank fraud desk, employer IT team, or cybercrime portal.
 */
export function formatIncidentSummaryReport(
  input: IncidentInput,
  plan: IncidentResponsePlan,
  completedStepIds: Record<string, boolean>,
  incidentDateTime?: string
): string {
  const selectedLabels = input.incidentTypes.map(
    (id) => INCIDENT_OPTION_CARDS.find((c) => c.id === id)?.label ?? id
  );

  const safeDescription = redactSecretsForReport(
    input.description.trim() || "No additional narrative provided."
  );
  const safeActionsTaken = redactSecretsForReport(
    input.actionsAlreadyTaken?.trim() || "None recorded yet."
  );

  const completedTasks = plan.recoveryChecklist
    .filter((s) => completedStepIds[s.id] ?? s.completed)
    .map((s) => `- [Done] ${s.task}`);
  const pendingSteps = plan.recoveryChecklist
    .filter((s) => !(completedStepIds[s.id] ?? s.completed))
    .map((s) => `- [${s.priority}] ${s.task} (${s.reason})`);

  const exposedInfo =
    input.sharedInfoTypes.length > 0
      ? input.sharedInfoTypes.join(", ")
      : selectedLabels.join("; ");

  return [
    "SCAMSHIELD AI — INCIDENT SUMMARY REPORT (NO SECRETS STORED)",
    `Severity: ${plan.severity}`,
    `Approximate Date/Time: ${incidentDateTime?.trim() || input.timeSinceIncident || "Not specified"}`,
    `Selected Incident(s): ${selectedLabels.join("; ")}`,
    `Information Potentially Exposed: ${exposedInfo}`,
    `Money Transferred: ${input.moneyTransferred.toUpperCase()} | Account Access: ${input.stillHasAccountAccess.toUpperCase()} | Device Access Risk: ${input.attackerHasDeviceAccess.toUpperCase()}`,
    "",
    "Incident Description:",
    safeDescription,
    "",
    "Actions Already Taken:",
    safeActionsTaken,
    ...(completedTasks.length > 0 ? ["", "Completed Recovery Checklist Items:", ...completedTasks] : []),
    "",
    "Recommended Next Steps:",
    ...(pendingSteps.length > 0 ? pendingSteps : ["- All checklist items marked completed."]),
    "",
    "Evidence to Preserve:",
    ...plan.evidenceToPreserve.map((e) => `- ${e}`),
    "",
    `Note: ${plan.disclaimer}`,
  ].join("\n");
}
