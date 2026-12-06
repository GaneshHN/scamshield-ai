/**
 * Unit tests for Feature 03: AI Scam Incident Response & Recovery Assistant.
 * Covers all 7 required incident scenarios, severity calibration, India cybercrime
 * reporting guidance, secret-redaction, and anti-secret-solicitation guards.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  buildIncidentPrompt,
  calibrateIncidentSeverity,
  parseIncidentInput,
  redactSensitiveSecrets,
  validateAndCalibrateIncidentPlan,
} from "../server/incidentResponseEngine.ts";
import { formatIncidentSummaryReport } from "../src/utils/incidentReport.ts";

test("Scenario 1: OTP disclosure triggers High/Critical severity and banking containment steps", () => {
  const input = parseIncidentInput({
    incidentTypes: ["shared_otp"],
    description: "Caller pretending to be bank support got my 6-digit OTP.",
    timeSinceIncident: "Just now (under 15 minutes)",
    sharedInfoTypes: ["OTP / Verification Code"],
    moneyTransferred: "no",
    stillHasAccountAccess: "yes",
    attackerHasDeviceAccess: "no",
    countryRegion: "India",
  });
  assert.ok(input);

  const plan = validateAndCalibrateIncidentPlan(
    {
      severity: "Informational", // Model under-classification should be overridden
      followUpQuestions: [
        "What is the OTP you shared?", // Must be stripped!
        "Did you receive any debit SMS after the call?",
      ],
    },
    input
  );

  assert.equal(plan.severity, "High");
  assert.ok(
    plan.recoveryChecklist.some((s) =>
      s.task.toLowerCase().includes("contact your bank")
    )
  );
  assert.ok(
    plan.recoveryChecklist.some((s) =>
      s.task.toLowerCase().includes("trusted device")
    )
  );
  assert.equal(plan.followUpQuestions.length, 1);
  assert.ok(!plan.followUpQuestions[0].toLowerCase().includes("what is the otp"));
});

test("Scenario 2: Password disclosure escalates to Critical when account access is lost", () => {
  const withAccess = parseIncidentInput({
    incidentTypes: ["entered_password"],
    description: "Entered my email password on a fake login page.",
    stillHasAccountAccess: "yes",
    moneyTransferred: "no",
    attackerHasDeviceAccess: "no",
  });
  assert.ok(withAccess);
  assert.equal(calibrateIncidentSeverity(withAccess).severity, "High");

  const lockedOut = parseIncidentInput({
    incidentTypes: ["entered_password", "shared_otp"],
    description: "Entered password and code, now locked out of my account.",
    stillHasAccountAccess: "no",
    moneyTransferred: "no",
    attackerHasDeviceAccess: "no",
  });
  assert.ok(lockedOut);
  const plan = validateAndCalibrateIncidentPlan({}, lockedOut);
  assert.equal(plan.severity, "Critical");
  assert.ok(
    plan.recoveryChecklist.some((s) =>
      s.task.toLowerCase().includes("change the password")
    )
  );
});

test("Scenario 3: Unauthorized payment triggers Critical severity and India 1930 / cybercrime.gov.in guidance", () => {
  const input = parseIncidentInput({
    incidentTypes: ["transferred_money"],
    description: "Sent ₹25,000 via UPI to a fake parcel clearance link.",
    moneyTransferred: "yes",
    stillHasAccountAccess: "yes",
    attackerHasDeviceAccess: "no",
    countryRegion: "India",
  });
  assert.ok(input);

  const plan = validateAndCalibrateIncidentPlan({}, input);
  assert.equal(plan.severity, "Critical");
  assert.ok(
    plan.reportingResources.some((r) => r.url === "https://cybercrime.gov.in/")
  );
  assert.ok(
    plan.reportingResources.some((r) => r.contact.includes("1930"))
  );
  assert.ok(
    plan.evidenceToPreserve.some((e) => e.toLowerCase().includes("utr"))
  );
  assert.match(plan.disclaimer, /cannot guarantee financial recovery/i);
});

test("Scenario 4: Remote access app installation prioritizes disconnecting internet and trusted device resets", () => {
  const input = parseIncidentInput({
    incidentTypes: ["installed_app", "shared_screen"],
    description: "Support caller had me install AnyDesk QuickSupport.",
    attackerHasDeviceAccess: "yes",
    moneyTransferred: "unsure",
    stillHasAccountAccess: "yes",
  });
  assert.ok(input);

  const plan = validateAndCalibrateIncidentPlan({}, input);
  assert.equal(plan.severity, "Critical");
  assert.ok(
    plan.recoveryChecklist.some((s) =>
      s.task.toLowerCase().includes("disconnect")
    )
  );
  assert.ok(
    plan.recoveryChecklist.some((s) =>
      s.task.toLowerCase().includes("separate, trusted device")
    )
  );
  assert.ok(
    plan.recoveryChecklist.some((s) =>
      s.task.toLowerCase().includes("uninstall unknown apps")
    )
  );
});

test("Scenario 5: Clicking a phishing link without data submission stays Informational and asks clarifying questions", () => {
  const input = parseIncidentInput({
    incidentTypes: ["clicked_link"],
    description: "Tapped a link in an SMS and immediately closed the tab.",
    sharedInfoTypes: [],
    moneyTransferred: "no",
    stillHasAccountAccess: "yes",
    attackerHasDeviceAccess: "no",
  });
  assert.ok(input);

  const plan = validateAndCalibrateIncidentPlan({}, input);
  assert.equal(plan.severity, "Informational");
  assert.match(plan.summary, /alone does not automatically mean/i);
  assert.ok(plan.followUpQuestions.length >= 1);
});

test("Scenario 6 & 7: Identity document disclosure is High severity; uncertain incident is Moderate with guidance", () => {
  const docInput = parseIncidentInput({
    incidentTypes: ["shared_documents"],
    description: "Uploaded passport photo for a fake remote job.",
    sharedInfoTypes: ["Government ID / Personal Documents"],
    moneyTransferred: "no",
    stillHasAccountAccess: "yes",
    attackerHasDeviceAccess: "no",
  });
  assert.ok(docInput);
  const docPlan = validateAndCalibrateIncidentPlan({}, docInput);
  assert.equal(docPlan.severity, "High");
  assert.ok(
    docPlan.recoveryChecklist.some((s) =>
      s.task.toLowerCase().includes("id documents")
    )
  );

  const unsureInput = parseIncidentInput({
    incidentTypes: ["unsure"],
    description: "Received weird texts and replied once, not sure what else.",
    moneyTransferred: "unsure",
    stillHasAccountAccess: "yes",
    attackerHasDeviceAccess: "no",
  });
  assert.ok(unsureInput);
  const unsurePlan = validateAndCalibrateIncidentPlan({}, unsureInput);
  assert.equal(unsurePlan.severity, "Moderate");
  assert.ok(unsurePlan.followUpQuestions.length >= 1);
  assert.match(buildIncidentPrompt(unsureInput), /NEVER ask for passwords/i);
});

test("Secret redaction strips accidental card numbers, OTPs, and PINs from incident reports", () => {
  const rawDesc =
    "I typed card 4111 2222 3333 4444 and OTP: 849201 and PIN=9912 on the form.";
  const redacted = redactSensitiveSecrets(rawDesc);
  assert.ok(!redacted.includes("4111 2222 3333 4444"));
  assert.ok(!redacted.includes("849201"));
  assert.ok(!redacted.includes("9912"));

  const input = parseIncidentInput({
    incidentTypes: ["shared_banking"],
    description: rawDesc,
    moneyTransferred: "no",
    stillHasAccountAccess: "yes",
    attackerHasDeviceAccess: "no",
  });
  assert.ok(input);
  const plan = validateAndCalibrateIncidentPlan({}, input);
  const reportText = formatIncidentSummaryReport(
    input,
    plan,
    { [plan.recoveryChecklist[0].id]: true },
    "2026-12-06 11:45 AM"
  );

  assert.ok(!reportText.includes("4111 2222 3333 4444"));
  assert.ok(!reportText.includes("849201"));
  assert.ok(!reportText.includes("9912"));
  assert.match(reportText, /NO SECRETS STORED/);
  assert.match(reportText, /\[Done\]/);
});
