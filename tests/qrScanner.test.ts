/**
 * Unit tests for Feature 05: AI QR Code Scam and Phishing Detection.
 * Generates controlled PNG, JPEG, and WebP QR images in-memory via `qrcode`
 * and `sharp` (never touching real malicious QR codes) to verify decoding,
 * multi-QR extraction, URL forensics, UPI payment inspection, and validation.
 */
import test from "node:test";
import assert from "node:assert/strict";
import QRCode from "qrcode";
import sharp from "sharp";
import {
  MERCHANT_VERIFICATION_WARNING,
  PAYMENT_VERIFICATION_WARNING,
  scanQrCodeImage,
} from "../server/qrScanner.ts";

async function makeQrPngBuffer(payload: string, size = 260): Promise<Buffer> {
  return QRCode.toBuffer(payload, {
    type: "png",
    width: size,
    margin: 4,
    errorCorrectionLevel: "M",
  });
}

test("1. Normal website QR (PNG) decodes cleanly and includes merchant warning", async () => {
  const buf = await makeQrPngBuffer("https://store.example.com/menu");
  const result = await scanQrCodeImage("image/png", buf.toString("base64"), {
    enableLiveUrlIntel: false,
  });

  assert.equal(result.decodingStatus, "Decoded");
  assert.equal(result.codesFound, 1);
  assert.equal(result.findings[0].destinationType, "url");
  assert.equal(result.findings[0].rawPayload, "https://store.example.com/menu");
  assert.equal(
    result.findings[0].urlInspection?.registeredDomain,
    "example.com"
  );
  assert.equal(result.overallVerdict, "Safe");
  assert.equal(result.merchantWarning, MERCHANT_VERIFICATION_WARNING);
});

test("2. Shortened URL QR flags URL shortener obscurity", async () => {
  const buf = await makeQrPngBuffer("https://bit.ly/3xDemoLink");
  const result = await scanQrCodeImage("image/png", buf.toString("base64"), {
    enableLiveUrlIntel: false,
  });

  assert.equal(result.decodingStatus, "Decoded");
  assert.equal(result.findings[0].destinationType, "url");
  assert.ok(
    result.findings[0].urlInspection?.indicators?.some(
      (i) => i.code === "URL_SHORTENER"
    )
  );
});

test("3. Suspicious URL QR works across JPEG and WebP formats and detects brand impersonation", async () => {
  const pngBuf = await makeQrPngBuffer("https://login.apple.com.evil.test/signin");

  const jpegBuf = await sharp(pngBuf).jpeg({ quality: 92 }).toBuffer();
  const jpegResult = await scanQrCodeImage(
    "image/jpeg",
    jpegBuf.toString("base64"),
    { enableLiveUrlIntel: false }
  );
  assert.equal(jpegResult.decodingStatus, "Decoded");
  assert.equal(jpegResult.overallVerdict, "High Risk");
  assert.equal(
    jpegResult.findings[0].urlInspection?.registeredDomain,
    "evil.test"
  );
  assert.equal(
    jpegResult.findings[0].urlInspection?.brandImpersonation?.detected,
    true
  );

  const webpBuf = await sharp(pngBuf).webp({ quality: 95 }).toBuffer();
  const webpResult = await scanQrCodeImage(
    "image/webp",
    webpBuf.toString("base64"),
    { enableLiveUrlIntel: false }
  );
  assert.equal(webpResult.decodingStatus, "Decoded");
  assert.equal(webpResult.overallVerdict, "High Risk");
});

test("4. UPI payment QR extracts payee, VPA, amount, currency, description, and flags lures", async () => {
  const upiUri =
    "upi://pay?pa=refund-desk@okaxis&pn=Amazon%20Refund&am=1999&cu=INR&tn=Claim%20cashback%20prize";
  const buf = await makeQrPngBuffer(upiUri, 320);

  const result = await scanQrCodeImage("image/png", buf.toString("base64"), {
    enableLiveUrlIntel: false,
  });

  assert.equal(result.decodingStatus, "Decoded");
  const finding = result.findings[0];
  assert.equal(finding.destinationType, "payment_uri");
  assert.equal(finding.paymentDetails?.scheme, "UPI");
  assert.equal(finding.paymentDetails?.payeeName, "Amazon Refund");
  assert.equal(finding.paymentDetails?.paymentAddress, "refund-desk@okaxis");
  assert.equal(finding.paymentDetails?.amount, "1999");
  assert.equal(finding.paymentDetails?.currency, "INR");
  assert.equal(finding.paymentDetails?.description, "Claim cashback prize");
  assert.equal(
    finding.paymentDetails?.verificationWarning,
    PAYMENT_VERIFICATION_WARNING
  );
  assert.equal(finding.verdict, "High Risk");
  assert.ok(
    finding.indicators.some((i) => i.label.includes("prize, refund, or KYC lure"))
  );
  assert.ok(
    finding.indicators.some((i) => i.label.includes("consumer UPI handle"))
  );
});

test("5. Plain-text QR decodes cleanly without URL or payment false positives", async () => {
  const buf = await makeQrPngBuffer("Table 14 Menu - Welcome to Cafe Example");
  const result = await scanQrCodeImage("image/png", buf.toString("base64"), {
    enableLiveUrlIntel: false,
  });

  assert.equal(result.decodingStatus, "Decoded");
  assert.equal(result.findings[0].destinationType, "plain_text");
  assert.equal(
    result.findings[0].rawPayload,
    "Table 14 Menu - Welcome to Cafe Example"
  );
  assert.equal(result.overallVerdict, "Safe");
  assert.equal(result.overallRiskScore, 0);
});

test("6. Invalid QR images, blank PNGs, tiny dimensions, and bad MIME types are handled safely", async () => {
  // Blank white PNG (valid image, no QR)
  const blankPng = await sharp({
    create: {
      width: 200,
      height: 200,
      channels: 3,
      background: { r: 255, g: 255, b: 255 },
    },
  })
    .png()
    .toBuffer();
  const noQr = await scanQrCodeImage("image/png", blankPng.toString("base64"));
  assert.equal(noQr.decodingStatus, "No QR Found");
  assert.equal(noQr.imageMetadata.width, 200);

  // Corrupt bytes
  const corrupt = await scanQrCodeImage(
    "image/png",
    Buffer.from("not-a-real-png").toString("base64")
  );
  assert.equal(corrupt.decodingStatus, "Invalid Image");

  // Unsupported MIME type
  const badMime = await scanQrCodeImage("image/gif", blankPng.toString("base64"));
  assert.equal(badMime.decodingStatus, "Invalid Image");

  // Tiny image < 16px
  const tinyPng = await sharp({
    create: {
      width: 10,
      height: 10,
      channels: 3,
      background: { r: 255, g: 255, b: 255 },
    },
  })
    .png()
    .toBuffer();
  const tinyResult = await scanQrCodeImage("image/png", tinyPng.toString("base64"));
  assert.equal(tinyResult.decodingStatus, "Invalid Image");
});

test("7. Image containing multiple QR codes extracts and analyzes all payloads", async () => {
  const qr1 = await makeQrPngBuffer("https://store.example.com/menu", 220);
  const qr2 = await makeQrPngBuffer("https://bit.ly/3xDemoLink", 220);

  const compositePng = await sharp({
    create: {
      width: 520,
      height: 260,
      channels: 4,
      background: { r: 255, g: 255, b: 255, alpha: 1 },
    },
  })
    .composite([
      { input: qr1, left: 20, top: 20 },
      { input: qr2, left: 280, top: 20 },
    ])
    .png()
    .toBuffer();

  const result = await scanQrCodeImage(
    "image/png",
    compositePng.toString("base64"),
    { enableLiveUrlIntel: false }
  );

  assert.equal(result.decodingStatus, "Decoded");
  assert.equal(result.codesFound, 2);
  const payloads = result.findings.map((f) => f.rawPayload).sort();
  assert.deepEqual(payloads, [
    "https://bit.ly/3xDemoLink",
    "https://store.example.com/menu",
  ]);
  assert.ok(result.overallRiskScore > 0);
});

test("8. Uppercase UPI scheme and query parameter names are parsed accurately", async () => {
  const buf = await makeQrPngBuffer(
    "UPI://PAY?PA=merchant@okicici&PN=Cafe%20Example&AM=250&CU=INR&TN=Coffee",
    280
  );
  const result = await scanQrCodeImage("image/png", buf.toString("base64"), {
    enableLiveUrlIntel: false,
  });

  assert.equal(result.decodingStatus, "Decoded");
  const details = result.findings[0].paymentDetails;
  assert.equal(details?.scheme, "UPI");
  assert.equal(details?.paymentAddress, "merchant@okicici");
  assert.equal(details?.payeeName, "Cafe Example");
  assert.equal(details?.amount, "250");
  assert.equal(details?.currency, "INR");
  assert.equal(details?.description, "Coffee");
});
