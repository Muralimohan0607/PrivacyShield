import crypto from "node:crypto";

export type InventoryLike = {
  id: string;
  category: string;
  service: string;
  purpose: string;
  shared: boolean;
  protection: string;
  createdAt?: string;
  encrypted?: boolean;
};

export type ActivityLike = {
  action: string;
  timestamp: string;
  device?: string;
  status?: string;
};

/* -------------------------------------------------------------------------- */
/* 1. AI-Based Privacy Threat Detection                                       */
/* -------------------------------------------------------------------------- */
export function analyzePrivacyThreats(input: {
  inventory: InventoryLike[];
  recentActivities?: ActivityLike[];
  riskThreshold?: number;
}) {
  const items = input.inventory;
  const activities = input.recentActivities ?? [];
  const findings: {
    id: string;
    severity: "Low" | "Moderate" | "High" | "Critical";
    title: string;
    detail: string;
    recommendation: string;
  }[] = [];

  const unreviewedShared = items.filter(
    x => x.shared && /not reviewed|permission review needed/i.test(x.protection)
  );
  const sensitiveCategories = items.filter(
    x => x.shared && /location|contact|device|purchase/i.test(x.category)
  );
  const unencryptedShared = items.filter(x => x.shared && !x.encrypted);

  if (unreviewedShared.length > 0) {
    findings.push({
      id: "threat-unreviewed-shared",
      severity: unreviewedShared.length >= 2 ? "High" : "Moderate",
      title: "Unreviewed external data sharing",
      detail: `${unreviewedShared.length} shared service(s) (${unreviewedShared
        .slice(0, 3)
        .map(x => x.service)
        .join(", ")}) have no verified protection control.`,
      recommendation: "Enable MFA and review app permissions for every shared service."
    });
  }

  if (sensitiveCategories.length >= 2) {
    findings.push({
      id: "threat-sensitive-exposure",
      severity: sensitiveCategories.length >= 4 ? "Critical" : "High",
      title: "High-sensitivity category overlap",
      detail: `${sensitiveCategories.length} services receive location, device, contact, or purchase data — increasing cross-app tracking correlation.`,
      recommendation: "Revoke background location and limit ad/tracking identifiers on mobile devices."
    });
  }

  if (unencryptedShared.length >= 3) {
    findings.push({
      id: "threat-unencrypted-vault",
      severity: "Moderate",
      title: "Plaintext vault metadata detected",
      detail: `${unencryptedShared.length} shared vault records are not protected with field-level vault encryption.`,
      recommendation: "Unlock AES-256-GCM field-level encryption in the Vault tab for sensitive notes."
    });
  }

  // Suspicious access pattern checks on recent activities
  const failedAuthCount = activities.filter(a => /fail|denied|blocked/i.test(a.action + " " + (a.status || ""))).length;
  const distinctDevices = new Set(activities.map(a => a.device).filter(Boolean));
  const lateNightEvents = activities.filter(a => {
    const h = new Date(a.timestamp).getHours();
    return !Number.isNaN(h) && (h >= 1 && h <= 4);
  }).length;

  if (failedAuthCount >= 2) {
    findings.push({
      id: "threat-failed-auth",
      severity: "High",
      title: "Repeated failed or blocked access attempts",
      detail: `${failedAuthCount} failed or blocked authentication/security events detected in recent logs.`,
      recommendation: "Verify active sessions in Zero-Trust Settings and enable step-up re-authentication."
    });
  }

  if (distinctDevices.size >= 3) {
    findings.push({
      id: "threat-multi-device",
      severity: "Moderate",
      title: "Multiple concurrent device fingerprints",
      detail: `Activity observed across ${distinctDevices.size} distinct devices or browsers.`,
      recommendation: "Review your Device & Session History and revoke any unrecognized sessions."
    });
  }

  if (lateNightEvents >= 2) {
    findings.push({
      id: "threat-offhours",
      severity: "Low",
      title: "Unusual off-hours account activity",
      detail: `${lateNightEvents} workspace events occurred between 01:00 and 04:59 local time.`,
      recommendation: "Confirm these actions in your Security Audit Logs."
    });
  }

  const total = Math.max(items.length, 1);
  const rawScore = Math.min(
    100,
    Math.round(
      (unreviewedShared.length / total) * 45 +
        (sensitiveCategories.length / total) * 28 +
        Math.min(20, failedAuthCount * 8 + (distinctDevices.size >= 3 ? 10 : 0)) +
        (unencryptedShared.length >= 3 ? 7 : 0)
    )
  );

  const level: "Low" | "Moderate" | "High" | "Critical" =
    rawScore >= 75 ? "Critical" : rawScore >= 50 ? "High" : rawScore >= 25 ? "Moderate" : "Low";

  const thresholdExceeded = typeof input.riskThreshold === "number" && rawScore >= input.riskThreshold;

  const actions = Array.from(
    new Set([
      ...findings.map(f => f.recommendation),
      "Keep MFA enabled on primary email and financial accounts.",
      "Run a privacy scan after installing new mobile apps or granting permissions."
    ])
  ).slice(0, 5);

  return {
    score: rawScore,
    level,
    thresholdExceeded,
    analyzedAt: new Date().toISOString(),
    findings:
      findings.length > 0
        ? findings
        : [
            {
              id: "threat-baseline-ok",
              severity: "Low" as const,
              title: "No unusual threat patterns detected",
              detail: "Current vault permissions and recent access patterns appear within normal baseline.",
              recommendation: "Continue periodic permission reviews and session checks."
            }
          ],
    recommendedActions: actions
  };
}

/* -------------------------------------------------------------------------- */
/* 2. Digital Footprint Scanner (SSRF-safe allowlisted public profile check)  */
/* -------------------------------------------------------------------------- */
const ALLOWED_PUBLIC_HOSTS = new Set([
  "github.com",
  "www.github.com",
  "gitlab.com",
  "www.gitlab.com",
  "linkedin.com",
  "www.linkedin.com",
  "x.com",
  "www.x.com",
  "twitter.com",
  "www.twitter.com",
  "instagram.com",
  "www.instagram.com",
  "facebook.com",
  "www.facebook.com",
  "reddit.com",
  "www.reddit.com",
  "medium.com",
  "dev.to",
  "stackoverflow.com",
  "youtube.com",
  "www.youtube.com",
  "linktr.ee",
  "about.me",
  "gravatar.com"
]);

function isPrivateOrDisallowedHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (
    lower === "localhost" ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower === "metadata.google.internal" ||
    /^127\./.test(lower) ||
    /^10\./.test(lower) ||
    /^192\.168\./.test(lower) ||
    /^169\.254\./.test(lower) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(lower) ||
    /^\[?::1\]?$/.test(lower) ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(lower)
  ) {
    return true;
  }
  return false;
}

export async function scanDigitalFootprint(input: {
  urls: string[];
  publicBioText?: string;
  externalConsent?: boolean;
}) {
  const results: {
    url: string;
    platform: string;
    reachable: boolean;
    exposureLevel: "Low" | "Moderate" | "High";
    findings: string[];
  }[] = [];

  for (const rawUrl of input.urls.slice(0, 5)) {
    const trimmed = rawUrl.trim();
    if (!trimmed) continue;

    let parsed: URL;
    try {
      parsed = new URL(trimmed.startsWith("http") ? trimmed : `https://${trimmed}`);
    } catch {
      results.push({
        url: trimmed,
        platform: "Invalid URL",
        reachable: false,
        exposureLevel: "Low",
        findings: ["URL format is invalid. Provide a full https:// public profile link."]
      });
      continue;
    }

    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      results.push({
        url: trimmed,
        platform: "Unsupported scheme",
        reachable: false,
        exposureLevel: "Low",
        findings: ["Only http:// and https:// public profile links are supported."]
      });
      continue;
    }

    const host = parsed.hostname.toLowerCase();
    if (isPrivateOrDisallowedHost(host)) {
      results.push({
        url: parsed.href,
        platform: "Blocked address",
        reachable: false,
        exposureLevel: "Low",
        findings: ["Local, private, and internal network addresses are blocked for security."]
      });
      continue;
    }

    const findings: string[] = [];
    const pathSegments = parsed.pathname.split("/").filter(Boolean);
    const handle = pathSegments[0] || "";
    const isAllowlisted = ALLOWED_PUBLIC_HOSTS.has(host);

    if (handle.length > 0 && /\d{4}/.test(handle)) {
      findings.push("Username/handle contains a 4-digit number (possible birth year or personal identifier).");
    }
    if (handle.includes(".") || handle.includes("_")) {
      findings.push("Handle pattern may link real first and last name across platforms.");
    }
    if (parsed.search.length > 1) {
      findings.push("URL includes query tracking parameters that may expose referral source.");
    }

    let reachable = false;
    if (isAllowlisted && input.externalConsent === true) {
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3500);
        const resp = await fetch(parsed.href, {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: { "User-Agent": "PrivacyShield-FootprintCheck/1.0" }
        });
        clearTimeout(timeout);
        reachable = resp.status >= 200 && resp.status < 400;
        const contentType = resp.headers.get("content-type") || "";
        if (reachable && contentType.includes("text/html")) {
          const chunk = (await resp.text()).slice(0, 60000);
          const textOnly = chunk.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<[^>]+>/gi, " ");
          const emails = textOnly.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
          const phones = textOnly.match(/(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}/g) || [];
          const filteredEmails = emails.filter(e => !/example\.com|noreply|github\.com|support@/i.test(e));
          if (filteredEmails.length > 0) {
            findings.push(`Public page appears to expose ${filteredEmails.length} email address(es).`);
          }
          if (phones.length > 0) {
            findings.push("Public page appears to contain phone-number formatted digits.");
          }
          if (/mailto:/i.test(chunk)) {
            findings.push("Direct mailto: contact link found in public page markup.");
          }
          if (findings.length === 0) {
            findings.push("Public profile is indexable by search engines; verify visibility settings.");
          }
        } else {
          findings.push("Profile host recognized; public HTML could not be inspected directly (login wall or redirect).");
        }
      } catch {
        findings.push("Profile host recognized; live page inspection timed out or was restricted by platform.");
      }
    } else {
      findings.push("Non-allowlisted domain analyzed structurally without outbound fetch for SSRF protection.");
    }

    const exposureLevel: "Low" | "Moderate" | "High" =
      findings.some(f => /email|phone|mailto/i.test(f))
        ? "High"
        : findings.length >= 2
          ? "Moderate"
          : "Low";

    results.push({
      url: parsed.href,
      platform: host.replace(/^www\./, ""),
      reachable,
      exposureLevel,
      findings
    });
  }

  // Also scan optional pasted public bio/profile text
  const bioAnalysis = input.publicBioText?.trim()
    ? detectAndMaskPii(input.publicBioText)
    : null;

  const highCount = results.filter(r => r.exposureLevel === "High").length;
  const modCount = results.filter(r => r.exposureLevel === "Moderate").length;
  const footprintScore = Math.min(
    100,
    highCount * 35 + modCount * 18 + (bioAnalysis ? Math.round(bioAnalysis.exposureScore * 0.5) : 0) + (results.length > 0 ? 10 : 0)
  );

  return {
    scannedAt: new Date().toISOString(),
    footprintScore,
    level: footprintScore >= 70 ? "High" : footprintScore >= 35 ? "Moderate" : "Low",
    profiles: results,
    bioPiiSummary: bioAnalysis
      ? {
          exposureScore: bioAnalysis.exposureScore,
          totalMatches: bioAnalysis.matches.length,
          maskedPreview: bioAnalysis.maskedText
        }
      : null,
    recommendations: [
      "Remove personal email addresses and phone numbers from public bios; use a relay or contact form instead.",
      "Avoid reusing the exact same handle across work, social, and forum accounts.",
      "Review search-engine indexing and public visibility toggles on every listed platform."
    ]
  };
}

/* -------------------------------------------------------------------------- */
/* 3. AI Phishing & Scam Detector                                             */
/* -------------------------------------------------------------------------- */
export type RiskBandLabel = "Low risk" | "Medium risk" | "High risk" | "Critical risk";

export function classifyIllustrativeRiskBand(score: number): RiskBandLabel {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  if (clamped >= 81) return "Critical risk";
  if (clamped >= 61) return "High risk";
  if (clamped >= 31) return "Medium risk";
  return "Low risk";
}

export const ILLUSTRATIVE_SCORE_DISCLAIMER =
  "Illustrative risk score (0–100) computed from explainable heuristic indicators — not a live device or network intrusion scan.";

export function analyzePhishingMessage(input: {
  sender?: string;
  subject?: string;
  message: string;
}) {
  const fullText = `${input.subject || ""}\n${input.message}`;
  const indicators: { category: string; severity: "Low" | "Moderate" | "High"; points: number; detail: string }[] = [];
  let risk = 5;

  // Extract URLs
  const urls = fullText.match(/https?:\/\/[^\s"'<>)]+/gi) || [];
  const suspiciousLinks: { url: string; reason: string; points: number }[] = [];

  for (const rawUrl of urls) {
    try {
      const u = new URL(rawUrl);
      const host = u.hostname.toLowerCase();
      if (u.protocol === "http:") {
        suspiciousLinks.push({ url: rawUrl, reason: "Unencrypted HTTP link (missing HTTPS).", points: 14 });
        risk += 14;
      }
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        suspiciousLinks.push({ url: rawUrl, reason: "Direct IP address URL instead of a legitimate domain.", points: 25 });
        risk += 25;
      }
      if (/bit\.ly|tinyurl\.com|t\.co|rb\.gy|shorturl|cutt\.ly|is\.gd/i.test(host)) {
        suspiciousLinks.push({ url: rawUrl, reason: "Shortened URL obscures the real destination.", points: 16 });
        risk += 16;
      }
      if (/\.(xyz|top|click|gq|tk|ml|cf|work|zip|mov|ru|buzz|invalid)$/i.test(host)) {
        suspiciousLinks.push({ url: rawUrl, reason: `High-risk or non-official top-level domain (.${host.split(".").pop()}).`, points: 18 });
        risk += 18;
      }
      if (host.includes("xn--")) {
        suspiciousLinks.push({ url: rawUrl, reason: "Punycode/IDN lookalike domain detected.", points: 26 });
        risk += 26;
      }
      if (/(paypal|apple|google|microsoft|amazon|bank|sbi|hdfc|netflix|verify|secure|login|kyc)/i.test(host) && host.split(".").length >= 3) {
        suspiciousLinks.push({ url: rawUrl, reason: "Brand/login keyword embedded in suspicious subdomain.", points: 20 });
        risk += 20;
      }
    } catch {
      suspiciousLinks.push({ url: rawUrl, reason: "Malformed link structure.", points: 12 });
      risk += 12;
    }
  }

  // Urgency & coercion cues
  if (/(urgent|immediately|within 24 hours|account suspended|will be locked|final notice|act now|verify immediately|legal action|blocked today)/i.test(fullText)) {
    indicators.push({
      category: "Urgency & pressure tactic",
      severity: "High",
      points: 22,
      detail: "Uses urgent deadlines or account-suspension threats to rush you past normal checks."
    });
    risk += 22;
  }

  // Credential / OTP / payment harvesting
  if (/(password|otp|one-time code|pin|cvv|credit card|bank account|wire transfer|gift card|crypto wallet|seed phrase|kyc update|upi pin)/i.test(fullText)) {
    indicators.push({
      category: "Sensitive credential or payment request",
      severity: "High",
      points: 28,
      detail: "Requests passwords, OTP codes, KYC updates, or payment details — legitimate providers never ask for these over messages."
    });
    risk += 28;
  }

  // Prize / too-good-to-be-true lure
  if (/(won a prize|lottery|claim your reward|free iphone|inheritance|guaranteed return|selected winner|cashback reward)/i.test(fullText)) {
    indicators.push({
      category: "Financial lure / scam hook",
      severity: "High",
      points: 24,
      detail: "Promises unexpected rewards or prizes commonly used in advance-fee scams."
    });
    risk += 24;
  }

  // Sender impersonation checks
  if (input.sender?.trim()) {
    const sender = input.sender.trim().toLowerCase();
    if (/(bank|support|security|admin|apple|google|amazon|paypal|irs|gov|kyc)/i.test(sender) && /@(gmail|yahoo|outlook|hotmail|protonmail|mail)\./i.test(sender)) {
      indicators.push({
        category: "Sender impersonation",
        severity: "High",
        points: 26,
        detail: `Claims to be an official service while sending from a free consumer email domain (${sender}).`
      });
      risk += 26;
    }
  }

  if (suspiciousLinks.length > 0) {
    const linkPts = suspiciousLinks.reduce((s, l) => s + l.points, 0);
    indicators.push({
      category: "Suspicious link pattern",
      severity: "High",
      points: linkPts,
      detail: `${suspiciousLinks.length} link(s) show obfuscation, lookalike domains, or unsafe transport.`
    });
  }

  const score = Math.min(100, risk);
  const riskBand = classifyIllustrativeRiskBand(score);
  const verdict: "Safe" | "Suspicious" | "Likely Phishing" =
    score >= 61 ? "Likely Phishing" : score >= 31 ? "Suspicious" : "Safe";

  const finalIndicators =
    indicators.length > 0
      ? indicators
      : [
          {
            category: "Baseline check",
            severity: "Low" as const,
            points: 5,
            detail: "No obvious phishing keywords or obfuscated links detected. Always verify unexpected requests independently."
          }
        ];

  const xai = {
    detectedIndicators: finalIndicators.map(i => `${i.category} (+${i.points} pts): ${i.detail}`),
    whyDangerous:
      score >= 61
        ? "Combining urgency, credential or payment requests, and deceptive links is the signature pattern of social engineering attacks designed to steal logins, OTPs, or money before you double-check."
        : score >= 31
          ? "Partial warning signs suggest this message may try to redirect you to an unofficial page or harvest personal information."
          : "No high-risk phishing indicators were detected, though targeted spear-phishing can still appear polite and clean.",
    nextSteps:
      score >= 61
        ? [
            "Do not click any link, download attachments, or reply with OTPs, PINs, or passwords.",
            "Open the organization's official app or type its known website address manually to verify your account status.",
            "Block and report the sender as spam/phishing, and if you already clicked or entered credentials, open Incident Center immediately."
          ]
        : score >= 31
          ? [
              "Avoid clicking links directly inside the message; verify through an official app or phone number you already trust.",
              "Check the sender's full email domain carefully for subtle misspellings."
            ]
          : [
              "Confirm unexpected requests through an independent channel before sharing personal details.",
              "Keep MFA enabled on email and financial accounts."
            ]
  };

  return {
    score,
    riskBand,
    disclaimer: ILLUSTRATIVE_SCORE_DISCLAIMER,
    verdict,
    suspiciousLinks,
    indicators: finalIndicators,
    xai,
    explanation: xai.whyDangerous
  };
}

/* -------------------------------------------------------------------------- */
/* 4. Data Breach Exposure Monitor                                            */
/* -------------------------------------------------------------------------- */
const DOCUMENTED_BREACH_SOURCES = [
  {
    name: "Public Credential Stuffing Lists (Combolist Advisories)",
    domainMatch: /(gmail\.com|yahoo\.com|hotmail\.com|outlook\.com|aol\.com)$/i,
    date: "2024–2026",
    exposedData: ["Email address", "Reused legacy passwords"],
    severity: "Moderate" as const,
    note: "Major consumer email domains frequently appear in recycled credential-stuffing lists if passwords are reused."
  },
  {
    name: "Synthetic Demo Breach Dataset (PrivacyShield Test)",
    domainMatch: /(example\.com|test\.com|demo\.org)$/i,
    date: "2025-09",
    exposedData: ["Email address", "Profile username", "Location preference"],
    severity: "High" as const,
    note: "Simulated breach match for demo/example email addresses to verify alerting and recovery workflows."
  }
];

export async function checkDataBreachExposure(
  email: string,
  options?: { externalConsent?: boolean }
) {
  const normalized = email.trim().toLowerCase();
  const domain = normalized.split("@")[1] || "";
  const emailHashPrefix = crypto.createHash("sha256").update(normalized).digest("hex").slice(0, 10);
  const hibpKey = (process.env.HIBP_API_KEY || "").trim();
  const externalConsent = options?.externalConsent === true;

  let liveSourceUsed = false;
  const exposures: {
    source: string;
    date: string;
    severity: "Low" | "Moderate" | "High";
    exposedData: string[];
    summary: string;
  }[] = [];

  if (hibpKey && externalConsent) {
    try {
      const resp = await fetch(
        `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(normalized)}?truncateResponse=false`,
        {
          headers: {
            "hibp-api-key": hibpKey,
            "user-agent": "PrivacyShield-BreachMonitor"
          }
        }
      );
      if (resp.status === 200) {
        liveSourceUsed = true;
        const rows = (await resp.json()) as {
          Name: string;
          BreachDate: string;
          DataClasses?: string[];
          Description?: string;
        }[];
        for (const row of rows.slice(0, 15)) {
          exposures.push({
            source: row.Name,
            date: row.BreachDate || "Unknown",
            severity: (row.DataClasses || []).some(c => /password|credit|bank|ssn/i.test(c)) ? "High" : "Moderate",
            exposedData: (row.DataClasses || ["Email address"]).slice(0, 6),
            summary: (row.Description || "Reported in Have I Been Pwned.").replace(/<[^>]+>/g, "").slice(0, 220)
          });
        }
      } else if (resp.status === 404) {
        liveSourceUsed = true;
      }
    } catch {
      /* Fall back transparently to advisory check below. */
    }
  }

  if (!liveSourceUsed) {
    for (const src of DOCUMENTED_BREACH_SOURCES) {
      if (src.domainMatch.test(domain)) {
        exposures.push({
          source: src.name,
          date: src.date,
          severity: src.severity,
          exposedData: src.exposedData,
          summary: src.note
        });
      }
    }
  }

  const exposed = exposures.length > 0;
  return {
    emailMasked: normalized.replace(/^(.{2}).*(@.*)$/, "$1***$2"),
    lookupFingerprint: emailHashPrefix,
    sourceMode: liveSourceUsed
      ? "Live Have I Been Pwned API (with user consent)"
      : !externalConsent
        ? "Local Breach Advisory Directory (external lookup skipped — consent not enabled)"
        : "Supported Breach Advisory Directory (configure HIBP_API_KEY for live HIBP lookup)",
    status: exposed ? "Potential Exposure Found" : "No Known Match in Checked Sources",
    exposures,
    checkedAt: new Date().toISOString(),
    recoverySteps: [
      "Change passwords immediately on any account reusing this email and password pair.",
      "Enable app-based Multi-Factor Authentication (MFA) on your email account first.",
      "Review active sessions and revoke unfamiliar devices.",
      "Use a password manager to generate unique 16+ character passwords for each site."
    ]
  };
}

/* -------------------------------------------------------------------------- */
/* 7. Automatic PII Detection, Classification & Masking                       */
/* -------------------------------------------------------------------------- */
export function detectAndMaskPii(text: string) {
  type MatchItem = {
    type: string;
    classification: "Sensitive" | "High-Risk PII" | "Contact PII";
    preview: string;
    count: number;
  };

  let masked = text;
  const counts = new Map<string, MatchItem>();

  const addMatch = (
    key: string,
    type: string,
    classification: MatchItem["classification"],
    sample: string
  ) => {
    const existing = counts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      counts.set(key, {
        type,
        classification,
        preview: sample.length > 6 ? `${sample.slice(0, 2)}***${sample.slice(-2)}` : "***",
        count: 1
      });
    }
  };

  // Emails
  masked = masked.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, m => {
    addMatch("email", "Email Address", "Contact PII", m);
    const [, domain] = m.split("@");
    return `[EMAIL_REDACTED@${domain}]`;
  });

  // Phone numbers (international / US / IN)
  masked = masked.replace(/(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\b[6-9]\d{9}\b)/g, m => {
    addMatch("phone", "Phone Number", "Contact PII", m);
    return "[PHONE_REDACTED]";
  });

  // Payment card numbers (13-16 digits)
  masked = masked.replace(/\b(?:\d[ -]*?){13,16}\b/g, m => {
    const digits = m.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 16) return m;
    addMatch("card", "Payment Card Number", "High-Risk PII", digits);
    return "[CARD_REDACTED]";
  });

  // US SSN pattern
  masked = masked.replace(/\b\d{3}-\d{2}-\d{4}\b/g, m => {
    addMatch("ssn", "Government ID (SSN)", "High-Risk PII", m);
    return "[GOV_ID_REDACTED]";
  });

  // India PAN pattern (ABCDE1234F)
  masked = masked.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, m => {
    addMatch("pan", "Tax ID (PAN)", "High-Risk PII", m);
    return "[TAX_ID_REDACTED]";
  });

  // India Aadhaar-like 12-digit spaced pattern
  masked = masked.replace(/\b\d{4}\s\d{4}\s\d{4}\b/g, m => {
    addMatch("aadhaar", "National ID (12-digit)", "High-Risk PII", m);
    return "[NATIONAL_ID_REDACTED]";
  });

  // Named person patterns (heuristic: "Name: First Last" or "My name is First Last")
  masked = masked.replace(
    /\b((?:name|customer|user|patient|employee|contact)\s*[:=-]\s*)([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b/gi,
    (_full, prefix: string, nameVal: string) => {
      addMatch("name", "Person Name", "Sensitive", nameVal);
      return `${prefix}[NAME_REDACTED]`;
    }
  );
  masked = masked.replace(
    /\b(my name is\s+)([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b/gi,
    (_full, prefix: string, nameVal: string) => {
      addMatch("name", "Person Name", "Sensitive", nameVal);
      return `${prefix}[NAME_REDACTED]`;
    }
  );

  // Street address heuristic
  masked = masked.replace(
    /\b\d{1,5}\s+[A-Z][a-zA-Z0-9.\s]{2,25}\s(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b/g,
    m => {
      addMatch("address", "Physical Address", "Sensitive", m);
      return "[ADDRESS_REDACTED]";
    }
  );

  const matches = Array.from(counts.values());
  let score = 0;
  for (const item of matches) {
    const weight =
      item.classification === "High-Risk PII" ? 35 : item.classification === "Sensitive" ? 20 : 15;
    score += weight + Math.min(15, (item.count - 1) * 5);
  }
  const exposureScore = Math.min(100, score);

  return {
    exposureScore,
    level: exposureScore >= 70 ? "Critical" : exposureScore >= 40 ? "High" : exposureScore >= 15 ? "Moderate" : "Low",
    matches,
    maskedText: masked
  };
}

/* -------------------------------------------------------------------------- */
/* 9. Privacy Compliance Analyzer (Policy + GDPR + India DPDP Act)            */
/* -------------------------------------------------------------------------- */
export function analyzePrivacyCompliance(input: {
  policyText: string;
  retentionDays?: number;
  hasExplicitConsent?: boolean;
}) {
  const text = input.policyText || "";
  const checks = [
    {
      framework: "GDPR Art. 6 / DPDP Sec. 6",
      control: "Lawful basis & explicit consent",
      passed: /consent|opt-in|withdraw consent|lawful basis/i.test(text) || Boolean(input.hasExplicitConsent),
      guidance: "Clearly state the purpose and allow users to grant and withdraw consent as easily as they gave it."
    },
    {
      framework: "GDPR Art. 5 / DPDP Sec. 8",
      control: "Data retention & erasure period",
      passed: /retention|delete|erasure|stored for|days|months|years/i.test(text) || (typeof input.retentionDays === "number" && input.retentionDays <= 365),
      guidance: "Define an explicit retention duration and automatic deletion once the purpose is fulfilled."
    },
    {
      framework: "GDPR Art. 15–17 / DPDP Sec. 11–12",
      control: "User access, correction & deletion rights",
      passed: /right to access|right to delete|correction|erasure|request deletion|data principal/i.test(text),
      guidance: "Document how users can request a copy, correction, or deletion of their personal data."
    },
    {
      framework: "GDPR Art. 13 / DPDP Sec. 5",
      control: "Third-party sharing & sub-processor disclosure",
      passed: /third-party|third party|partners|processors|service providers|do not sell/i.test(text),
      guidance: "List categories of third parties receiving data and disclose whether data is shared for advertising."
    },
    {
      framework: "GDPR Art. 32 / DPDP Sec. 8(5)",
      control: "Security safeguards & breach notification",
      passed: /encrypt|security safeguards|breach notification|unauthorized access|protect your data/i.test(text),
      guidance: "Commit to technical safeguards (encryption, access controls) and timely breach notification."
    },
    {
      framework: "DPDP Sec. 13 / GDPR Art. 37",
      control: "Grievance officer / Data Protection contact",
      passed: /dpo|data protection officer|grievance|privacy@|contact us/i.test(text),
      guidance: "Publish a clear privacy contact or Grievance Officer address for user inquiries."
    }
  ];

  const redFlags: string[] = [];
  if (/sell your (personal )?data|monetize|share with advertisers/i.test(text)) {
    redFlags.push("Policy mentions selling or monetizing personal data with advertisers.");
  }
  if (/indefinitely|forever|perpetual license/i.test(text)) {
    redFlags.push("Indefinite retention or perpetual data license detected.");
  }
  if (/without notice|at any time without informing/i.test(text)) {
    redFlags.push("Policy reserves the right to change terms without notifying users.");
  }

  const passedCount = checks.filter(c => c.passed).length;
  const complianceScore = Math.max(
    0,
    Math.round((passedCount / checks.length) * 100) - redFlags.length * 12
  );

  return {
    complianceScore,
    status: complianceScore >= 80 ? "Strong Alignment" : complianceScore >= 50 ? "Partial Alignment" : "Needs Attention",
    checks,
    redFlags,
    retentionSummary:
      typeof input.retentionDays === "number"
        ? input.retentionDays <= 90
          ? `Short retention (${input.retentionDays} days) — strong data minimization.`
          : input.retentionDays <= 365
            ? `Moderate retention (${input.retentionDays} days) — review annually.`
            : `Long retention (${input.retentionDays} days) — consider shortening under GDPR/DPDP minimization principles.`
        : "No retention period specified."
  };
}

/* -------------------------------------------------------------------------- */
/* 14. Predictive Privacy Risk Analytics                                      */
/* -------------------------------------------------------------------------- */
export function predictPrivacyRiskTrend(history: { score: number; createdAt: string }[]) {
  const ordered = [...history]
    .filter(h => typeof h.score === "number" && !Number.isNaN(h.score))
    .sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));

  if (ordered.length === 0) {
    return {
      trend: "Stable" as const,
      slopePerScan: 0,
      currentScore: 38,
      forecastNext3: [38, 38, 38],
      insight: "Run at least 2 privacy scans to detect risk trends and forecast future exposure."
    };
  }

  if (ordered.length === 1) {
    const s = ordered[0].score;
    return {
      trend: "Stable" as const,
      slopePerScan: 0,
      currentScore: s,
      forecastNext3: [s, s, s],
      insight: "One scan recorded. Run another scan after updating your vault to unlock trend forecasting."
    };
  }

  // Simple ordinary least squares linear regression over scan index
  const n = ordered.length;
  let sumX = 0;
  let sumY = 0;
  let sumXY = 0;
  let sumXX = 0;

  ordered.forEach((pt, idx) => {
    sumX += idx;
    sumY += pt.score;
    sumXY += idx * pt.score;
    sumXX += idx * idx;
  });

  const denom = n * sumXX - sumX * sumX || 1;
  const slope = (n * sumXY - sumX * sumY) / denom;
  const intercept = (sumY - slope * sumX) / n;

  const forecastNext3 = [0, 1, 2].map(step =>
    Math.max(0, Math.min(100, Math.round(intercept + slope * (n + step))))
  );

  const trend: "Increasing" | "Improving" | "Stable" =
    slope >= 2 ? "Increasing" : slope <= -2 ? "Improving" : "Stable";

  const currentScore = ordered[ordered.length - 1].score;
  const insight =
    trend === "Increasing"
      ? `Your risk score is trending upward (+${slope.toFixed(1)} pts/scan). Review newly added shared apps to reverse this trend.`
      : trend === "Improving"
        ? `Great progress — your privacy risk is decreasing (${slope.toFixed(1)} pts/scan) as you close protection gaps.`
        : "Your privacy risk score has remained steady across recent scans.";

  return {
    trend,
    slopePerScan: Number(slope.toFixed(1)),
    currentScore,
    forecastNext3,
    insight
  };
}

/* -------------------------------------------------------------------------- */
/* 6. Privacy Policy Plain-Language Explainer Helper                          */
/* -------------------------------------------------------------------------- */
export function explainPrivacyPolicyStructured(policyText: string) {
  const compliance = analyzePrivacyCompliance({ policyText });
  const text = policyText.trim();

  const dataCollected: string[] = [];
  if (/email|phone|name|address|contact/i.test(text)) dataCollected.push("Contact details (name, email, phone, or postal address)");
  if (/location|gps|geolocation|ip address/i.test(text)) dataCollected.push("Location and network identifiers (GPS or IP address)");
  if (/cookie|tracking|analytics|device id|fingerprint|telemetry/i.test(text)) dataCollected.push("Device identifiers, cookies, and browsing analytics");
  if (/payment|billing|card|transaction|purchase/i.test(text)) dataCollected.push("Billing, purchase, or payment metadata");
  if (/biometric|camera|microphone|contacts list|photos/i.test(text)) dataCollected.push("Sensitive device permissions (camera, mic, contacts, or biometrics)");
  if (dataCollected.length === 0) dataCollected.push("General account and usage information (exact fields not clearly itemized)");

  const sharingPractices: string[] = [];
  if (/advertis|marketing partner|ad network|targeted ads/i.test(text)) sharingPractices.push("Shares data with advertising or marketing partners for profiling/targeted ads.");
  if (/third[- ]party|service provider|sub-processor|vendor|affiliate/i.test(text)) sharingPractices.push("Shares data with third-party service providers or corporate affiliates.");
  if (/law enforcement|legal obligation|subpoena|government/i.test(text)) sharingPractices.push("May disclose information to comply with legal requests.");
  if (/do not sell|never sell/i.test(text)) sharingPractices.push("States that personal data is not sold directly to data brokers.");
  if (sharingPractices.length === 0) sharingPractices.push("Third-party sharing terms are vague or omitted — verify before granting permissions.");

  const concerns = [
    ...compliance.redFlags,
    ...compliance.checks.filter(c => !c.passed).map(c => `Missing clarity on: ${c.control} (${c.framework})`)
  ];

  const riskLevel: "Low" | "Moderate" | "High" | "Critical" =
    compliance.redFlags.length >= 2 || compliance.complianceScore < 40
      ? "High"
      : compliance.complianceScore < 70
        ? "Moderate"
        : "Low";

  const plainSummary =
    riskLevel === "High"
      ? "This privacy policy contains notable transparency gaps or broad data-sharing clauses. Limit optional permissions and opt out of marketing/tracking where possible."
      : riskLevel === "Moderate"
        ? "This policy covers basic privacy disclosures but leaves some user-control or retention details unclear."
        : "This policy clearly outlines core user rights, consent controls, and data protection practices.";

  return {
    plainSummary,
    riskLevel,
    complianceScore: compliance.complianceScore,
    dataCollected,
    sharingPractices,
    concerns: concerns.length > 0 ? concerns : ["No major red flags detected in the provided excerpt."],
    recommendations: [
      "Opt out of personalized advertising and non-essential analytics cookies.",
      "Review how to request data export or deletion before storing sensitive information.",
      "Use an email alias rather than your primary personal email when signing up."
    ]
  };
}

/* -------------------------------------------------------------------------- */
/* 7. AI Incident Response Assistant                                          */
/* -------------------------------------------------------------------------- */
export type IncidentScenario =
  | "email_compromise"
  | "banking_fraud"
  | "social_hacked"
  | "phishing_clicked"
  | "device_malware"
  | "breach_notice";

export function buildIncidentResponsePlan(input: {
  scenario: IncidentScenario;
  details?: string;
}) {
  const plans: Record<
    IncidentScenario,
    {
      title: string;
      urgency: "Critical" | "High" | "Moderate";
      summary: string;
      immediateSteps: string[];
      recoverySteps: string[];
      mfaAndPasswordSteps: string[];
      checklist: { id: string; phase: "Immediate" | "Recovery" | "Hardening"; task: string }[];
    }
  > = {
    email_compromise: {
      title: "Email Account Compromise Response",
      urgency: "Critical",
      summary: "Because email controls password resets for banking and social accounts, lock down email access and check forwarding rules immediately.",
      immediateSteps: [
        "Sign out all active devices/sessions from your email security settings.",
        "Change your email password immediately from a clean, trusted device.",
        "Inspect email forwarding rules, filters, and recovery phone/email settings for unauthorized additions."
      ],
      recoverySteps: [
        "Check your Sent and Trash folders for phishing messages or password-reset requests sent by the attacker.",
        "Notify close contacts if spam or scam emails were sent from your address.",
        "Review connected third-party OAuth apps and revoke unfamiliar access."
      ],
      mfaAndPasswordSteps: [
        "Enable app-based Multi-Factor Authentication (Authenticator app or passkey) rather than SMS alone.",
        "Generate a unique 16+ character password and update any other sites where that password was reused."
      ],
      checklist: [
        { id: "em-1", phase: "Immediate", task: "Reset primary email password from a trusted device" },
        { id: "em-2", phase: "Immediate", task: "Sign out all active sessions & revoke unknown devices" },
        { id: "em-3", phase: "Immediate", task: "Remove any unknown mail-forwarding rules or filters" },
        { id: "em-4", phase: "Recovery", task: "Verify recovery phone number and backup email address" },
        { id: "em-5", phase: "Recovery", task: "Revoke suspicious third-party connected apps" },
        { id: "em-6", phase: "Hardening", task: "Turn on app-based MFA / Passkey and store backup codes offline" }
      ]
    },
    banking_fraud: {
      title: "Banking, Card, or UPI Fraud Response",
      urgency: "Critical",
      summary: "Freeze payment instruments immediately via your bank's official helpline or app before taking any other step.",
      immediateSteps: [
        "Freeze or block affected debit/credit cards and disable UPI/netbanking temporarily through your bank's official app or helpline.",
        "Do NOT call phone numbers found in suspicious SMS messages — use the official number printed on the back of your card.",
        "Take screenshots of fraudulent transaction IDs, timestamps, and scammer messages."
      ],
      recoverySteps: [
        "File an official unauthorized-transaction dispute with your bank immediately to preserve zero-liability protection.",
        "Report cyber financial fraud to your national cybercrime portal (e.g., cybercrime.gov.in / 1930 in India, or FTC/IC3 in the US).",
        "Monitor statements and credit reports closely for 90 days."
      ],
      mfaAndPasswordSteps: [
        "Change your banking login password, UPI PIN, and linked email password.",
        "Enable real-time transaction alerts and lower daily transfer limits."
      ],
      checklist: [
        { id: "bk-1", phase: "Immediate", task: "Block affected card / pause UPI via official bank app" },
        { id: "bk-2", phase: "Immediate", task: "Capture screenshots & transaction reference IDs" },
        { id: "bk-3", phase: "Recovery", task: "Submit bank fraud dispute and national cybercrime report" },
        { id: "bk-4", phase: "Recovery", task: "Reset banking password, UPI PIN, and email password" },
        { id: "bk-5", phase: "Hardening", task: "Enable strict transaction limits and SMS/app alerts" }
      ]
    },
    social_hacked: {
      title: "Social Media Account Takeover Response",
      urgency: "High",
      summary: "Regain account control quickly to prevent attackers from impersonating you and scamming your friends or followers.",
      immediateSteps: [
        "Use the platform's official 'Account Compromised / Hacked' recovery portal immediately.",
        "Revoke active login sessions and connected third-party apps.",
        "Warn close friends via another channel not to send money or click links sent from your account."
      ],
      recoverySteps: [
        "Confirm your registered email and phone number were not altered.",
        "Remove unauthorized posts, bio links, or direct messages sent during the compromise."
      ],
      mfaAndPasswordSteps: [
        "Set a brand-new 16+ character unique password.",
        "Enable authenticator-app MFA and save recovery codes safely."
      ],
      checklist: [
        { id: "sc-1", phase: "Immediate", task: "Trigger official platform hacked-account recovery flow" },
        { id: "sc-2", phase: "Immediate", task: "Log out all active sessions and unknown devices" },
        { id: "sc-3", phase: "Recovery", task: "Alert contacts so they ignore scam DMs from your handle" },
        { id: "sc-4", phase: "Hardening", task: "Enable app-based MFA and update reused passwords" }
      ]
    },
    phishing_clicked: {
      title: "Phishing Link or Credential Exposure Response",
      urgency: "High",
      summary: "If you entered a password or OTP on a phishing page, assume attackers already have it and rotate credentials right away.",
      immediateSteps: [
        "Disconnect from the suspicious page immediately — do not enter any additional OTP or personal info.",
        "Change the password on the targeted account immediately AND on any other service sharing that password.",
        "Check your Downloads folder and delete any unexpected APK, EXE, DMG, or ZIP files without opening them."
      ],
      recoverySteps: [
        "Revoke active sessions on the affected service.",
        "Run a trusted antivirus/malware scan if a file was downloaded or opened.",
        "Report the phishing domain/message to your email or messaging provider."
      ],
      mfaAndPasswordSteps: [
        "Enable phishing-resistant MFA (Passkey / FIDO2 or Authenticator app).",
        "Use a password manager so autofill never triggers on lookalike phishing domains."
      ],
      checklist: [
        { id: "ph-1", phase: "Immediate", task: "Close phishing page and change the exposed password now" },
        { id: "ph-2", phase: "Immediate", task: "Change any other account reusing the same password" },
        { id: "ph-3", phase: "Recovery", task: "Verify no malicious files or browser extensions were installed" },
        { id: "ph-4", phase: "Hardening", task: "Enable Passkey or Authenticator-app MFA on the account" }
      ]
    },
    device_malware: {
      title: "Suspected Device Malware or Spyware Response",
      urgency: "Critical",
      summary: "Isolate the device first so spyware cannot capture new passwords or two-factor codes.",
      immediateSteps: [
        "Turn on Airplane Mode or disconnect Wi-Fi/mobile data on the suspected device.",
        "Do NOT log into banking or email accounts from the suspected device.",
        "Use a separate clean device to change your primary email and financial passwords."
      ],
      recoverySteps: [
        "Inspect installed apps, browser extensions, and accessibility/device-admin permissions; uninstall unrecognized apps.",
        "Back up essential photos/documents (avoid backing up unknown apps or executables).",
        "If spyware or remote-access apps persist, perform a full OS update or factory reset."
      ],
      mfaAndPasswordSteps: [
        "Rotate critical passwords from a clean device after isolation.",
        "Revoke the compromised device from Google/Apple trusted devices list."
      ],
      checklist: [
        { id: "dv-1", phase: "Immediate", task: "Disconnect suspected device from internet" },
        { id: "dv-2", phase: "Immediate", task: "Reset email & banking passwords from a separate clean device" },
        { id: "dv-3", phase: "Recovery", task: "Audit installed apps, device-admin rights & browser extensions" },
        { id: "dv-4", phase: "Recovery", task: "Run reputable malware scan or perform clean factory reset" },
        { id: "dv-5", phase: "Hardening", task: "Enable OS auto-updates and install apps only from official stores" }
      ]
    },
    breach_notice: {
      title: "Data Breach Notification Response",
      urgency: "Moderate",
      summary: "Limit blast radius by replacing any reused passwords and watching for targeted phishing using the leaked details.",
      immediateSteps: [
        "Check exactly which data fields were exposed (password, email, phone, address, or payment card).",
        "Change your password on the breached service and anywhere else you used a similar password."
      ],
      recoverySteps: [
        "Be extra cautious of emails or calls referencing your leaked phone number or address.",
        "If payment cards or national IDs were exposed, request a card replacement or credit freeze."
      ],
      mfaAndPasswordSteps: [
        "Turn on MFA on the breached service and your primary email account.",
        "Store a unique generated password in a password manager."
      ],
      checklist: [
        { id: "br-1", phase: "Immediate", task: "Confirm which personal data fields were included in the breach" },
        { id: "br-2", phase: "Immediate", task: "Replace password on breached site and any reused accounts" },
        { id: "br-3", phase: "Recovery", task: "Watch for follow-up phishing referencing leaked info" },
        { id: "br-4", phase: "Hardening", task: "Enable MFA and monitor email via Breach Monitor" }
      ]
    }
  };

  const selected = plans[input.scenario];
  return {
    ...selected,
    scenario: input.scenario,
    customContext: input.details?.trim() || "",
    generatedAt: new Date().toISOString()
  };
}

/* -------------------------------------------------------------------------- */
/* 8. Smart Privacy Recommendation Engine (Prioritized + Live Risk Delta)     */
/* -------------------------------------------------------------------------- */
export type SmartRecommendation = {
  id: string;
  severity: "Critical" | "High" | "Moderate" | "Low";
  title: string;
  action: string;
  impactPoints: number;
  affectedServices: string[];
  reason: string;
  targetTool?: "phishing_lab" | "tutor" | "url_scanner" | "password" | "incident" | "vault" | "audit";
};

export type PersonalizationSignals = {
  completedSteps?: string[];
  totalChecklistSteps?: number;
  quizHistory?: { topic: string; score: number; total: number; createdAt?: string }[];
  simulationStats?: { completed: number; avgAccuracy: number };
};

export function buildSmartRecommendations(
  inventory: InventoryLike[],
  signals?: PersonalizationSignals
): SmartRecommendation[] {
  const recs: SmartRecommendation[] = [];

  // 1. Quiz-driven personalized recommendations
  const quizHistory = signals?.quizHistory || [];
  if (quizHistory.length === 0) {
    recs.push({
      id: "smart-first-quiz",
      severity: "Moderate",
      title: "Take your first Cyber Quiz to personalize defenses",
      action: "Complete a quick 2-minute Phishing or Password quiz so PrivacyShield can tailor guidance to your knowledge gaps.",
      impactPoints: 8,
      affectedServices: ["Cyber Quiz"],
      reason: "Personalized: No quiz results recorded yet",
      targetTool: "tutor"
    });
  } else {
    const weakQuiz = quizHistory.find(q => q.total > 0 && q.score / q.total < 0.8);
    if (weakQuiz) {
      const isPhish = /phish|scam/i.test(weakQuiz.topic);
      const isPwd = /password|mfa/i.test(weakQuiz.topic);
      recs.push({
        id: `smart-quiz-gap-${weakQuiz.topic.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
        severity: "High",
        title: isPhish
          ? "Practice spotting scam red flags in the Phishing Simulation Lab"
          : isPwd
            ? "Upgrade weak or reused passwords with MFA"
            : `Reinforce ${weakQuiz.topic} defenses`,
        action: isPhish
          ? "Run a safe fictional phishing drill to sharpen link, sender, and urgency inspection skills."
          : isPwd
            ? "Use the local Password Checker to replace short passwords and enable Authenticator MFA."
            : `Review the key takeaways for ${weakQuiz.topic} and retake the short quiz to lock in safe habits.`,
        impactPoints: 14,
        affectedServices: [weakQuiz.topic],
        reason: `Based on your ${weakQuiz.topic} quiz (${weakQuiz.score}/${weakQuiz.total})`,
        targetTool: isPhish ? "phishing_lab" : isPwd ? "password" : "tutor"
      });
    }
  }

  // 2. Phishing Simulation Lab personalized drill
  const simStats = signals?.simulationStats;
  if (!simStats || simStats.completed === 0) {
    recs.push({
      id: "smart-sim-lab",
      severity: "Moderate",
      title: "Try a fictional drill in the AI Phishing Simulation Lab",
      action: "Practice identifying red flags in safe, fictional scam messages before encountering a real one.",
      impactPoints: 10,
      affectedServices: ["Phishing Simulation Lab"],
      reason: "Personalized: 0 simulation drills completed",
      targetTool: "phishing_lab"
    });
  } else if (simStats.avgAccuracy < 80) {
    recs.push({
      id: "smart-sim-accuracy",
      severity: "High",
      title: "Improve red-flag detection accuracy",
      action: "Practice another Email or WhatsApp drill focusing on lookalike domains and urgent OTP traps.",
      impactPoints: 12,
      affectedServices: ["Phishing Simulation Lab"],
      reason: `Based on ${simStats.completed} drill(s) (${Math.round(simStats.avgAccuracy)}% avg accuracy)`,
      targetTool: "phishing_lab"
    });
  }

  // 3. Privacy checklist progress personalization
  const completedCount = signals?.completedSteps?.length ?? 0;
  const totalChecks = signals?.totalChecklistSteps ?? 4;
  if (completedCount < totalChecks) {
    const remaining = Math.max(1, totalChecks - completedCount);
    recs.push({
      id: "smart-audit-remaining",
      severity: remaining >= 3 ? "High" : "Moderate",
      title: `Finish ${remaining} remaining Privacy Audit check${remaining === 1 ? "" : "s"}`,
      action: "Complete your open Privacy Audit checklist items to tighten permissions and reduce external data sharing.",
      impactPoints: Math.min(18, remaining * 5),
      affectedServices: ["Privacy Audit"],
      reason: `Based on Privacy Audit progress (${completedCount}/${totalChecks} completed)`,
      targetTool: "audit"
    });
  }

  // 4. Vault & sharing posture signals
  const unreviewedShared = inventory.filter(
    x => x.shared && /not reviewed|permission review needed/i.test(x.protection)
  );
  if (unreviewedShared.length > 0) {
    recs.push({
      id: "smart-unreviewed-shared",
      severity: unreviewedShared.length >= 2 ? "Critical" : "High",
      title: "Lock down unreviewed shared accounts",
      action: `Review permissions and enable MFA on ${unreviewedShared.map(x => x.service).slice(0, 3).join(", ")}.`,
      impactPoints: Math.min(24, unreviewedShared.length * 10),
      affectedServices: unreviewedShared.map(x => x.service),
      reason: `Based on ${unreviewedShared.length} unreviewed shared vault item(s)`,
      targetTool: "vault"
    });
  }

  const locationShared = inventory.filter(x => x.shared && /location/i.test(x.category));
  if (locationShared.length > 0) {
    recs.push({
      id: "smart-location",
      severity: "High",
      title: "Restrict continuous location sharing",
      action: `Switch ${locationShared.map(x => x.service).slice(0, 3).join(", ")} to 'While Using App' or approximate location only.`,
      impactPoints: 12,
      affectedServices: locationShared.map(x => x.service),
      reason: "Based on shared Location entries in your Vault",
      targetTool: "vault"
    });
  }

  const unencryptedShared = inventory.filter(x => x.shared && !x.encrypted);
  if (unencryptedShared.length > 0) {
    recs.push({
      id: "smart-encrypt",
      severity: "Moderate",
      title: "Encrypt sensitive vault notes",
      action: "Unlock AES-256-GCM field encryption in your Vault to protect sensitive purpose notes at rest.",
      impactPoints: 8,
      affectedServices: unencryptedShared.slice(0, 4).map(x => x.service),
      reason: `Based on ${unencryptedShared.length} unencrypted vault note(s)`,
      targetTool: "vault"
    });
  }

  recs.push({
    id: "smart-mfa-baseline",
    severity: "Low",
    title: "Audit active sessions & passkeys",
    action: "Complete Zero-Trust MFA verification and revoke any older browser sessions in Settings.",
    impactPoints: 5,
    affectedServices: ["Primary Account"],
    reason: "Ongoing Zero-Trust hygiene baseline",
    targetTool: "audit"
  });

  return recs.slice(0, 6);
}

/* -------------------------------------------------------------------------- */
/* 10. AI Threat Intelligence Explainer & Trusted Emerging Threats Feed       */
/* -------------------------------------------------------------------------- */
export const EMERGING_THREATS_FEED = [
  {
    id: "ti-quishing",
    name: "QR Code Phishing (Quishing)",
    category: "Social Engineering",
    severity: "High" as const,
    source: "CISA / NCSC Advisory Taxonomy",
    summary: "Attackers embed malicious links inside QR codes on parking meters, courier slips, or PDF invoices to bypass email link filters and push victims onto mobile browsers.",
    indicators: ["Unsolicited PDF asking you to scan a QR code to verify MFA", "Shortened or lookalike mobile login URLs"],
    preventiveActions: [
      "Preview the full destination URL before tapping a scanned QR link.",
      "Never enter banking or work credentials from a QR code inside an email or flyer."
    ]
  },
  {
    id: "ti-infostealer",
    name: "Browser Session Infostealers",
    category: "Malware",
    severity: "Critical" as const,
    source: "CERT-In / Threat Intel Synthesis",
    summary: "Trojanized downloads and fake software updates quietly steal saved browser cookies and session tokens, letting attackers hijack accounts even after MFA.",
    indicators: ["Cracked software installers or fake PDF converter tools", "Sudden active sessions from unknown countries"],
    preventiveActions: [
      "Install software strictly from official vendor stores; avoid cracked tools.",
      "Use a dedicated password manager and revoke stale browser sessions regularly."
    ]
  },
  {
    id: "ti-deepfake-voice",
    name: "AI Voice Cloning & Impersonation Scams",
    category: "Fraud / Deepfake",
    severity: "High" as const,
    source: "Global Consumer Cyber Advisory",
    summary: "Scammers clone a family member's or manager's voice from short public social clips to request urgent UPI transfers, wire payments, or OTP codes.",
    indicators: ["Urgent financial request over voice call forbidding verification", "Pressure to pay via instant transfer or gift cards"],
    preventiveActions: [
      "Hang up and call the person back on their known saved phone number.",
      "Establish a private family safe word for emergency money requests."
    ]
  },
  {
    id: "ti-oauth-consent",
    name: "Illicit OAuth App Consent Phishing",
    category: "Identity Threat",
    severity: "High" as const,
    source: "OWASP / Cloud Identity Advisories",
    summary: "Malicious third-party apps trick users into clicking 'Allow' on an official Google/Microsoft OAuth screen, granting persistent read access to email or cloud files without stealing passwords.",
    indicators: ["Unverified app requesting Mail.Read or Drive access", "Unexpected consent screen after clicking a shared document link"],
    preventiveActions: [
      "Check the verified publisher badge and requested scopes before clicking Allow.",
      "Audit connected third-party apps in your Google/Microsoft account quarterly."
    ]
  },
  {
    id: "ti-sim-swap",
    name: "SIM Swapping & MFA Fatigue Attacks",
    category: "Account Takeover",
    severity: "Moderate" as const,
    source: "Telecom Security Guidelines",
    summary: "Attackers socially engineer mobile carriers to port your phone number or spam MFA push prompts until you accidentally approve one.",
    indicators: ["Sudden loss of mobile signal ('No Service')", "Repeated unexpected MFA login approval prompts"],
    preventiveActions: [
      "Move critical accounts from SMS codes to Authenticator apps or Passkeys.",
      "Set a SIM lock PIN and carrier port-out protection PIN."
    ]
  }
];

export function analyzeThreatIndicator(rawIndicator: string) {
  const indicator = rawIndicator.trim();
  let indicatorType = "General Threat Term / Keyword";
  let severity: "Low" | "Moderate" | "High" | "Critical" = "Moderate";
  const observations: string[] = [];
  const preventiveActions: string[] = [];

  if (/^CVE-\d{4}-\d{4,}$/i.test(indicator)) {
    indicatorType = "CVE Vulnerability Identifier";
    severity = "High";
    observations.push(`Recognized standardized Common Vulnerabilities and Exposures ID (${indicator.toUpperCase()}).`);
    observations.push("Check your OS, browser, and router vendor security bulletins to confirm whether a patch is available.");
    preventiveActions.push("Apply the latest vendor security patch immediately.");
    preventiveActions.push("Enable automatic updates for operating systems and browsers.");
  } else if (/^[a-f0-9]{64}$/i.test(indicator) || /^[a-f0-9]{32}$/i.test(indicator)) {
    indicatorType = indicator.length === 64 ? "SHA-256 File Hash" : "MD5 File Hash";
    severity = "High";
    observations.push("Cryptographic file digest detected — commonly used to verify malware indicators across trusted threat feeds.");
    observations.push("Never execute an untrusted binary whose hash appears in security alerts.");
    preventiveActions.push("Quarantine or delete the associated file and run a full endpoint antivirus scan.");
    preventiveActions.push("Cross-check the hash with trusted public reputation services (e.g., VirusTotal) without uploading sensitive personal files.");
  } else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(indicator)) {
    indicatorType = "IPv4 Network Address";
    const isPrivate = isPrivateOrDisallowedHost(indicator);
    severity = isPrivate ? "Low" : "Moderate";
    observations.push(
      isPrivate
        ? "This is a local/private network IP address (RFC 1918 / loopback), typically internal to your Wi-Fi router or device."
        : "Public IPv4 address indicator. Unexpected external IPs in login history can signal VPN use or unauthorized remote access."
    );
    preventiveActions.push("Verify whether this IP matches your home ISP or VPN; revoke unfamiliar active sessions.");
  } else if (/^https?:\/\//i.test(indicator) || /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(indicator)) {
    indicatorType = "URL / Domain Indicator";
    const phishCheck = analyzePhishingMessage({ message: indicator.startsWith("http") ? indicator : `https://${indicator}` });
    severity = phishCheck.score >= 60 ? "Critical" : phishCheck.score >= 30 ? "High" : "Moderate";
    observations.push(phishCheck.explanation);
    phishCheck.suspiciousLinks.forEach(l => observations.push(l.reason));
    preventiveActions.push("Do not enter credentials on untrusted domains; navigate directly to official bookmarks.");
    preventiveActions.push("Block suspicious domains using browser privacy protection or DNS filtering.");
  } else {
    const matchedFeed = EMERGING_THREATS_FEED.find(
      t =>
        t.name.toLowerCase().includes(indicator.toLowerCase()) ||
        t.summary.toLowerCase().includes(indicator.toLowerCase()) ||
        t.category.toLowerCase().includes(indicator.toLowerCase())
    );
    if (matchedFeed) {
      indicatorType = `Matched Advisory: ${matchedFeed.category}`;
      severity = matchedFeed.severity;
      observations.push(matchedFeed.summary);
      preventiveActions.push(...matchedFeed.preventiveActions);
    } else {
      observations.push("No known malicious hash, CVE, or high-risk domain syntax matched directly. Review the plain-language guidance below.");
      preventiveActions.push("Verify unexpected security warnings directly on official vendor websites.");
      preventiveActions.push("Keep MFA enabled and avoid downloading attachments from unverified senders.");
    }
  }

  return {
    indicator,
    indicatorType,
    severity,
    observations,
    preventiveActions,
    analyzedAt: new Date().toISOString()
  };
}

/* -------------------------------------------------------------------------- */
/* 14. AI Suspicious Activity Explainer                                       */
/* -------------------------------------------------------------------------- */
export function explainSuspiciousActivity(input: {
  auditLogs: { action: string; category: string; detail: string; device: string; status: string; createdAt: string }[];
  sessions: { id: string; device: string; browser: string; status: string; mfaVerified: boolean; createdAt: string }[];
}) {
  const findings: {
    id: string;
    severity: "Low" | "Moderate" | "High" | "Critical";
    eventTitle: string;
    whySuspicious: string;
    recommendedAction: string;
  }[] = [];

  const warningOrBlocked = input.auditLogs.filter(l => l.status === "warning" || l.status === "blocked");
  if (warningOrBlocked.length >= 2) {
    findings.push({
      id: "act-warnings",
      severity: warningOrBlocked.length >= 4 ? "Critical" : "High",
      eventTitle: `${warningOrBlocked.length} warning or blocked security events`,
      whySuspicious: `Repeated warning/blocked events (${warningOrBlocked.slice(0, 3).map(x => x.action).join(", ")}) can indicate unauthorized probing, failed re-authentication, or triggered threat alerts.`,
      recommendedAction: "Inspect each warning entry in Audit Logs, re-authenticate your account, and rotate compromised credentials."
    });
  }

  const revokedSessions = input.sessions.filter(s => s.status === "revoked");
  const activeSessions = input.sessions.filter(s => s.status === "active");
  const unverifiedMfaSessions = activeSessions.filter(s => !s.mfaVerified);

  if (unverifiedMfaSessions.length > 0) {
    findings.push({
      id: "act-unverified-mfa",
      severity: "Moderate",
      eventTitle: `${unverifiedMfaSessions.length} active session(s) without MFA verification`,
      whySuspicious: "Active sessions that have not completed Zero-Trust MFA verification provide weaker protection if a device or session token is shared.",
      recommendedAction: "Complete 6-digit MFA verification in Profile → Zero-Trust Authentication."
    });
  }

  const distinctDevices = new Set([
    ...input.sessions.map(s => `${s.device} (${s.browser})`),
    ...input.auditLogs.map(l => l.device)
  ].filter(Boolean));

  if (distinctDevices.size >= 3) {
    findings.push({
      id: "act-multi-device",
      severity: "High",
      eventTitle: `Access across ${distinctDevices.size} distinct devices/browsers`,
      whySuspicious: "Sudden access from multiple different browsers or operating systems may indicate stolen session cookies or credential sharing.",
      recommendedAction: "Revoke every unrecognized session immediately and trigger Google step-up re-authentication."
    });
  }

  const deletionEvents = input.auditLogs.filter(l => /delet|revoke|role|suspend/i.test(l.action));
  if (deletionEvents.length >= 2) {
    findings.push({
      id: "act-sensitive-changes",
      severity: "Moderate",
      eventTitle: `${deletionEvents.length} sensitive deletion or permission changes`,
      whySuspicious: "Multiple deletions, session revocations, or role modifications in a short span are high-impact actions that attackers sometimes perform to cover tracks.",
      recommendedAction: "Confirm you authorized every deletion and role update, and export an Audit JSON snapshot."
    });
  }

  const offHours = input.auditLogs.filter(l => {
    const hr = new Date(l.createdAt).getHours();
    return !Number.isNaN(hr) && hr >= 1 && hr <= 4;
  });
  if (offHours.length > 0) {
    findings.push({
      id: "act-off-hours",
      severity: "Moderate",
      eventTitle: `${offHours.length} late-night activity event(s) (01:00–04:59)`,
      whySuspicious: "Account actions happening during typical sleeping hours can indicate automated scripts or remote access from a different time zone.",
      recommendedAction: "Verify the device name and timestamps; if unrecognized, sign out everywhere immediately."
    });
  }

  if (revokedSessions.length > 0) {
    findings.push({
      id: "act-revoked-history",
      severity: "Low",
      eventTitle: `${revokedSessions.length} previously revoked device session(s)`,
      whySuspicious: "Revoked sessions are good hygiene, but frequent revocations suggest checking why untrusted logins occurred.",
      recommendedAction: "Ensure your Google account password is unique and protected with Passkey/MFA."
    });
  }

  const riskScore = Math.min(
    100,
    findings.reduce(
      (sum, f) => sum + (f.severity === "Critical" ? 35 : f.severity === "High" ? 25 : f.severity === "Moderate" ? 14 : 6),
      8
    )
  );
  const verdict = riskScore >= 65 ? "High Suspicion" : riskScore >= 35 ? "Review Recommended" : "Normal Activity";

  return {
    riskScore,
    verdict,
    eventsAnalyzed: input.auditLogs.length + input.sessions.length,
    findings:
      findings.length > 0
        ? findings
        : [
            {
              id: "act-clean",
              severity: "Low" as const,
              eventTitle: "Activity matches normal baseline",
              whySuspicious: "No unusual login spikes, unrecognized multi-device bursts, or blocked access patterns were found.",
              recommendedAction: "Keep MFA verified and continue reviewing your audit logs periodically."
            }
          ],
    analyzedAt: new Date().toISOString()
  };
}

/* -------------------------------------------------------------------------- */
/* 16. Dedicated Website URL Safety Scanner                                   */
/* -------------------------------------------------------------------------- */
const HIGH_RISK_TLDS = /\.(tk|ml|ga|cf|gq|xyz|top|buzz|click|zip|mov|work|country|stream|download|rest|quest|cam)$/i;
const URL_SHORTENERS = /^(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|cutt\.ly|rb\.gy|shorturl\.at|rebrand\.ly)$/i;
const BRAND_SPOOF_TARGETS = [
  "google", "paypal", "amazon", "apple", "microsoft", "netflix",
  "whatsapp", "instagram", "facebook", "sbi", "hdfc", "icici",
  "paytm", "phonepe", "uidai", "incometax", "aadhaar", "axisbank"
];

function isPrivateOrBlockedHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    h === "localhost" ||
    h === "0.0.0.0" ||
    h === "::1" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".localhost")
  ) {
    return true;
  }
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h)) {
    return true;
  }
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) {
    return true;
  }
  if (/^(fc|fd|fe80)/i.test(h)) {
    return true;
  }
  return false;
}

export async function scanUrlSafety(
  rawInput: string,
  options?: { externalConsent?: boolean }
) {
  const externalConsent = options?.externalConsent === true;
  const trimmed = rawInput.trim();
  const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error("Enter a valid website URL (for example: https://example.com).");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only http:// and https:// URLs can be scanned.");
  }

  const host = parsed.hostname.toLowerCase();
  const findings: { severity: "Low" | "Moderate" | "High" | "Critical"; title: string; detail: string }[] = [];
  let riskPoints = 0;

  if (parsed.protocol !== "https:") {
    riskPoints += 26;
    findings.push({
      severity: "High",
      title: "Unencrypted HTTP connection",
      detail: "Traffic sent over plain HTTP can be intercepted or modified on public Wi-Fi networks."
    });
  }

  if (parsed.username || parsed.password || trimmed.includes("@")) {
    riskPoints += 35;
    findings.push({
      severity: "Critical",
      title: "Embedded credentials or '@' redirect trick",
      detail: "Attackers place a trusted domain before '@' to disguise the true destination host."
    });
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
    riskPoints += 32;
    findings.push({
      severity: "High",
      title: "Direct IP address instead of domain name",
      detail: "Legitimate websites rarely ask users to sign in or submit data on a raw IP address."
    });
  }

  if (host.includes("xn--")) {
    riskPoints += 28;
    findings.push({
      severity: "High",
      title: "Punycode / internationalized lookalike domain",
      detail: "Punycode domains (xn--) are sometimes used in homograph attacks to imitate familiar brands."
    });
  }

  if (HIGH_RISK_TLDS.test(host)) {
    riskPoints += 22;
    findings.push({
      severity: "Moderate",
      title: "Frequently abused top-level domain",
      detail: `The domain extension on ${host} appears disproportionately in disposable scam and phishing links.`
    });
  }

  if (URL_SHORTENERS.test(host)) {
    riskPoints += 18;
    findings.push({
      severity: "Moderate",
      title: "Shortened redirect link",
      detail: "URL shorteners hide the final destination website. Verify the target before signing in."
    });
  }

  const hostParts = host.split(".");
  if (hostParts.length >= 4) {
    riskPoints += 16;
    findings.push({
      severity: "Moderate",
      title: "Excessive subdomain nesting",
      detail: "Deeply nested subdomains are often used to make a malicious domain look like an official portal."
    });
  }

  const rootDomain = hostParts.slice(-2).join(".");
  const matchedBrand = BRAND_SPOOF_TARGETS.find(
    brand => host.includes(brand) && !rootDomain.startsWith(`${brand}.`)
  );
  if (matchedBrand) {
    riskPoints += 30;
    findings.push({
      severity: "High",
      title: `Possible brand impersonation (${matchedBrand})`,
      detail: `The link mentions "${matchedBrand}" outside the official primary domain (${rootDomain}).`
    });
  }

  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  if (/(login|signin|verify|kyc|otp|password|reset|bank|update-account|wallet|claim)/i.test(pathAndQuery)) {
    riskPoints += 15;
    findings.push({
      severity: "Moderate",
      title: "Sensitive action keywords in path",
      detail: "The URL path references login, KYC, OTP, or account verification—double-check the exact domain."
    });
  }

  if (parsed.search.length > 140 || /(token|session|password|passwd|secret|apikey|otp)=/i.test(parsed.search)) {
    riskPoints += 14;
    findings.push({
      severity: "Moderate",
      title: "Sensitive parameters in query string",
      detail: "Long or sensitive URL parameters can leak into browser history and referrer headers."
    });
  }

  // Optional live security header inspection (strictly blocked for private/internal hosts)
  let liveCheck: {
    checked: boolean;
    reachable: boolean;
    statusCode: number | null;
    finalUrl: string | null;
    securityHeaders: { hsts: boolean; csp: boolean; xFrameOptions: boolean; xContentTypeOptions: boolean };
  } = {
    checked: false,
    reachable: false,
    statusCode: null,
    finalUrl: null,
    securityHeaders: { hsts: false, csp: false, xFrameOptions: false, xContentTypeOptions: false }
  };

  if (externalConsent && !isPrivateOrBlockedHost(host)) {
    liveCheck.checked = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      const resp = await fetch(parsed.toString(), {
        method: "HEAD",
        redirect: "manual",
        signal: controller.signal,
        headers: { "User-Agent": "PrivacyShield-UrlScanner/1.0" }
      });
      liveCheck.reachable = true;
      liveCheck.statusCode = resp.status;
      const locationHeader = resp.headers.get("location");
      if (locationHeader) {
        try {
          const resolvedRedirect = new URL(locationHeader, parsed.toString());
          liveCheck.finalUrl = resolvedRedirect.toString();
        } catch {
          liveCheck.finalUrl = parsed.toString();
        }
      } else {
        liveCheck.finalUrl = resp.url || parsed.toString();
      }
      liveCheck.securityHeaders = {
        hsts: Boolean(resp.headers.get("strict-transport-security")),
        csp: Boolean(resp.headers.get("content-security-policy")),
        xFrameOptions: Boolean(resp.headers.get("x-frame-options")),
        xContentTypeOptions: Boolean(resp.headers.get("x-content-type-options"))
      };
      if (parsed.protocol === "https:" && !liveCheck.securityHeaders.hsts) {
        riskPoints += 6;
        findings.push({
          severity: "Low",
          title: "Missing HSTS transport header",
          detail: "The server does not advertise Strict-Transport-Security to enforce HTTPS automatically."
        });
      }
      if (liveCheck.finalUrl) {
        try {
          const finalHost = new URL(liveCheck.finalUrl).hostname.toLowerCase();
          if (isPrivateOrBlockedHost(finalHost)) {
            riskPoints += 24;
            findings.push({
              severity: "High",
              title: "Redirect to private or internal address blocked",
              detail: "The URL attempted to redirect toward an internal network address, which was safely blocked."
            });
          } else if (finalHost !== host && !finalHost.endsWith(`.${rootDomain}`)) {
            riskPoints += 14;
            findings.push({
              severity: "Moderate",
              title: "Cross-domain redirect detected",
              detail: `This link redirects from ${host} to ${finalHost}. Confirm you trust the final destination.`
            });
          }
        } catch {
          /* Ignore invalid finalUrl */
        }
      }
    } catch {
      liveCheck.reachable = false;
    } finally {
      clearTimeout(timer);
    }
  } else {
    findings.push({
      severity: "Moderate",
      title: "Local or private network address",
      detail: "Live network probing is disabled for localhost and private network addresses for safety."
    });
  }

  const clampedRisk = Math.min(100, riskPoints);
  const safetyScore = Math.max(0, 100 - clampedRisk);
  const riskBand = classifyIllustrativeRiskBand(clampedRisk);
  const verdict =
    clampedRisk >= 81
      ? "Critical Risk"
      : clampedRisk >= 61
        ? "High Risk"
        : clampedRisk >= 31
          ? "Medium Risk"
          : "Low Risk";

  const finalFindings =
    findings.length > 0
      ? findings
      : [
          {
            severity: "Low" as const,
            title: "No common URL phishing patterns found",
            detail: "The link uses HTTPS and passed domain spoofing, IP-host, and suspicious-path checks."
          }
        ];

  const xai = {
    detectedIndicators: finalFindings.map(f => `${f.title} (${f.severity}): ${f.detail}`),
    whyDangerous:
      clampedRisk >= 61
        ? "Links combining unsafe transport, lookalike domains, or credential/KYC paths are frequently used to host fake login pages that capture passwords, OTPs, or banking details."
        : clampedRisk >= 31
          ? "This URL contains warning traits (such as redirect masking, missing security headers, or sensitive query parameters) that increase impersonation or tracking risk."
          : "No common malicious URL traits were flagged in structural checks, though safe-looking links should still be verified before entering credentials.",
    nextSteps:
      clampedRisk >= 61
        ? [
            "Do not click or open this link in your primary browser.",
            "Navigate manually to the official website or verified mobile app instead of using links from messages.",
            "If you already entered a password or OTP on this site, change your password immediately and open Incident Center."
          ]
        : clampedRisk >= 31
          ? [
              "Confirm the sender and destination domain independently before signing in.",
              "Avoid submitting personal data, OTPs, or payment details on this link."
            ]
          : [
              "Verify the exact domain spelling in your browser address bar before logging in.",
              "Keep browser safe-browsing protection and passkeys enabled."
            ]
  };

  return {
    url: parsed.toString(),
    hostname: host,
    protocol: parsed.protocol.replace(":", "").toUpperCase(),
    safetyScore,
    riskScore: clampedRisk,
    riskBand,
    disclaimer: ILLUSTRATIVE_SCORE_DISCLAIMER,
    verdict,
    liveCheck,
    findings: finalFindings,
    xai,
    guidance: xai.whyDangerous,
    scannedAt: new Date().toISOString()
  };
}

/* -------------------------------------------------------------------------- */
/* 17. AI Phishing Simulation Lab (Safe, Strictly Fictional Scenarios)        */
/* -------------------------------------------------------------------------- */
export type PhishingSimFlag = {
  id: string;
  label: string;
  isRedFlag: boolean;
  explanation: string;
};

export type PhishingSimulationScenario = {
  id: string;
  channel: "Email" | "SMS" | "WhatsApp";
  difficulty: "Beginner" | "Intermediate" | "Advanced";
  title: string;
  sender: string;
  subject: string;
  message: string;
  riskScore: number;
  riskBand: RiskBandLabel;
  disclaimer: string;
  redFlags: PhishingSimFlag[];
  xai: {
    detectedIndicators: string[];
    whyDangerous: string;
    nextSteps: string[];
  };
};

export const PHISHING_SIMULATION_SCENARIOS: PhishingSimulationScenario[] = [
  {
    id: "sim-bank-kyc",
    channel: "SMS",
    difficulty: "Beginner",
    title: "Fictional Bank KYC Suspension Alert",
    sender: "+91-90000-00104 (Unverified Mobile)",
    subject: "URGENT: Bank Account Blocked Today",
    message:
      "Dear Customer, your SampleBank KYC expired today! Your account will be PERMANENTLY BLOCKED within 2 hours. Update PAN & OTP immediately at http://samplebank-kyc-update.example.invalid/verify",
    riskScore: 88,
    riskBand: "Critical risk",
    disclaimer: "Fictional training simulation only — uses RFC 2606 .invalid domain and collects no real data.",
    redFlags: [
      {
        id: "f1",
        label: "Extreme urgency threat ('permanently blocked within 2 hours')",
        isRedFlag: true,
        explanation: "Attackers manufacture panic so you act before checking your official banking app."
      },
      {
        id: "f2",
        label: "Unencrypted HTTP link on a non-official lookalike domain",
        isRedFlag: true,
        explanation: "The link uses plain HTTP and a fake domain instead of the bank's official domain."
      },
      {
        id: "f3",
        label: "Asks for PAN and OTP via a text message link",
        isRedFlag: true,
        explanation: "Banks never ask you to submit OTPs or complete KYC through an SMS link."
      },
      {
        id: "f4",
        label: "Sent from a random personal 10-digit mobile number",
        isRedFlag: true,
        explanation: "Official bank alerts come from registered sender headers, not random mobile numbers."
      },
      {
        id: "f5",
        label: "Uses the word 'Dear Customer' in English",
        isRedFlag: false,
        explanation: "While generic greetings can be a minor clue, English text alone is not a high-risk indicator compared to the fake link and OTP request."
      }
    ],
    xai: {
      detectedIndicators: [
        "Urgency & suspension threat (+22 pts)",
        "OTP & KYC credential harvest request (+28 pts)",
        "Unencrypted HTTP lookalike link (+34 pts)"
      ],
      whyDangerous:
        "This fictional simulation mimics India's most common KYC phishing scam: entering a bank login and OTP on a fake site lets attackers drain the account within seconds.",
      nextSteps: [
        "Never tap banking links inside SMS messages.",
        "Open your official bank app directly to verify whether KYC is actually due.",
        "Report scam SMS numbers to your carrier or cybercrime portal."
      ]
    }
  },
  {
    id: "sim-work-oauth",
    channel: "Email",
    difficulty: "Intermediate",
    title: "Fictional Cloud Storage Quota Warning",
    sender: "it-security-team@mail-support-desk.invalid",
    subject: "Action Required: Shared Workspace Storage 99% Full",
    message:
      "Hello Team Member, your cloud mailbox reached 99% capacity and incoming emails will pause at 5:00 PM today. Sign in with your workspace password at https://cloud-quota-reset.example.invalid/login to keep your files active.",
    riskScore: 76,
    riskBand: "High risk",
    disclaimer: "Fictional training simulation only — uses RFC 2606 .invalid domain and collects no real data.",
    redFlags: [
      {
        id: "w1",
        label: "External sender domain does not match your real organization",
        isRedFlag: true,
        explanation: "Always inspect the exact domain after '@' — scammers register lookalike IT support domains."
      },
      {
        id: "w2",
        label: "Deadline pressure claiming emails will stop at 5:00 PM",
        isRedFlag: true,
        explanation: "Creating fear of losing work emails nudges busy employees to sign in hastily."
      },
      {
        id: "w3",
        label: "Login link points to an unfamiliar third-party domain",
        isRedFlag: true,
        explanation: "Credential-harvesting pages imitate familiar SSO screens on a different domain."
      },
      {
        id: "w4",
        label: "Uses HTTPS padlock in the URL",
        isRedFlag: false,
        explanation: "HTTPS only encrypts traffic to the server — phishing websites also use HTTPS, so a padlock alone never proves a site is trustworthy."
      }
    ],
    xai: {
      detectedIndicators: [
        "Lookalike IT sender domain (+26 pts)",
        "External login link on unrelated domain (+28 pts)",
        "Artificial 5:00 PM cutoff deadline (+22 pts)"
      ],
      whyDangerous:
        "Even with HTTPS, fake workspace login portals steal your primary email password, allowing attackers to reset passwords on every other connected account.",
      nextSteps: [
        "Check storage directly inside your official workspace settings instead of clicking email links.",
        "Use Passkeys or hardware-backed MFA so fake login domains cannot reuse your credentials."
      ]
    }
  },
  {
    id: "sim-whatsapp-upi",
    channel: "WhatsApp",
    difficulty: "Advanced",
    title: "Fictional Courier Redelivery & UPI Collect Trap",
    sender: "ExpressParcel Desk (Unknown Business Account)",
    subject: "Parcel #EX-4920 Held — ₹12 Redelivery Fee",
    message:
      "Hi! Your parcel could not be delivered due to an incomplete pin code. Pay a refundable ₹12 verification fee by entering your UPI PIN on this collect link within 30 minutes: https://express-parcel-fee.example.invalid/pay-upi",
    riskScore: 84,
    riskBand: "Critical risk",
    disclaimer: "Fictional training simulation only — uses RFC 2606 .invalid domain and collects no real data.",
    redFlags: [
      {
        id: "u1",
        label: "Asks you to enter your UPI PIN for a tiny 'refundable fee'",
        isRedFlag: true,
        explanation: "Small-fee traps trick victims into approving malicious payment mandates or exposing card/UPI details."
      },
      {
        id: "u2",
        label: "Unverified WhatsApp contact with a 30-minute deadline",
        isRedFlag: true,
        explanation: "Scammers pressure you with a short timer so you don't check your actual shopping order history."
      },
      {
        id: "u3",
        label: "Unofficial payment link outside the real shopping or courier app",
        isRedFlag: true,
        explanation: "Legitimate deliveries are tracked inside the official e-commerce or courier app."
      },
      {
        id: "u4",
        label: "Mentions a tracking number (#EX-4920)",
        isRedFlag: false,
        explanation: "Scammers routinely invent fake reference numbers to appear authentic; the real red flags are the payment link, UPI PIN prompt, and urgency."
      }
    ],
    xai: {
      detectedIndicators: [
        "Payment / UPI PIN harvesting lure (+28 pts)",
        "30-minute urgency pressure (+22 pts)",
        "Unofficial payment domain (+34 pts)"
      ],
      whyDangerous:
        "A tiny ₹12 fee lure lowers your guard; the linked page often captures full debit/credit card details or initiates a much larger UPI debit request.",
      nextSteps: [
        "Remember: you NEVER need to enter a UPI PIN to receive a refund.",
        "Verify deliveries strictly inside the shopping app where you placed the order.",
        "Block and report suspicious WhatsApp business accounts."
      ]
    }
  }
];



