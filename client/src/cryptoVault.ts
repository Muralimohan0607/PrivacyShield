/* -------------------------------------------------------------------------- */
/* 8. Advanced Data Encryption (Real Web Crypto AES-256-GCM + PBKDF2)         */
/* -------------------------------------------------------------------------- */

const ENC_PREFIX = "enc:v1:";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function isEncryptedValue(value: string): boolean {
  return typeof value === "string" && value.startsWith(ENC_PREFIX);
}

async function deriveAesKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt as BufferSource,
      iterations: 150000,
      hash: "SHA-256"
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptFieldValue(plaintext: string, passphrase: string): Promise<string> {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt);
  const encoded = new TextEncoder().encode(plaintext);
  const cipherBuffer = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    encoded
  );
  const cipherBytes = new Uint8Array(cipherBuffer);
  const combined = new Uint8Array(salt.length + iv.length + cipherBytes.length);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(cipherBytes, salt.length + iv.length);
  return ENC_PREFIX + bytesToBase64(combined);
}

export async function decryptFieldValue(ciphertext: string, passphrase: string): Promise<string> {
  if (!isEncryptedValue(ciphertext)) return ciphertext;
  const combined = base64ToBytes(ciphertext.slice(ENC_PREFIX.length));
  if (combined.length < 29) {
    throw new Error("Invalid encrypted payload");
  }
  const salt = combined.slice(0, 16);
  const iv = combined.slice(16, 28);
  const data = combined.slice(28);
  const key = await deriveAesKey(passphrase, salt);
  const plainBuffer = await window.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    data as BufferSource
  );
  return new TextDecoder().decode(plainBuffer);
}

export async function computeShortFingerprint(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await window.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .slice(0, 8)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

/* -------------------------------------------------------------------------- */
/* 11. Password Security Analyzer (Zero Plaintext Storage — 100% In-Browser)  */
/* -------------------------------------------------------------------------- */

const COMMON_WEAK_PATTERNS = [
  "password", "123456", "qwerty", "admin", "welcome", "letmein",
  "iloveyou", "monkey", "dragon", "abc123", "passw0rd", "111111"
];

export type PasswordStrengthResult = {
  score: number;
  label: "Very Weak" | "Weak" | "Fair" | "Strong" | "Very Strong";
  entropyBits: number;
  crackEstimate: string;
  warnings: string[];
  passedChecks: string[];
};

export function analyzePasswordStrength(password: string, priorHashSet: Set<string>, currentHash?: string): PasswordStrengthResult {
  if (!password) {
    return {
      score: 0,
      label: "Very Weak",
      entropyBits: 0,
      crackEstimate: "Instant",
      warnings: ["Enter a password to evaluate — it is never saved or sent to any server."],
      passedChecks: []
    };
  }

  let pool = 0;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 32;

  const entropyBits = Math.round(password.length * Math.log2(Math.max(pool, 1)));
  const warnings: string[] = [];
  const passedChecks: string[] = [];

  if (password.length >= 16) passedChecks.push("Excellent length (16+ characters)");
  else if (password.length >= 12) passedChecks.push("Good length (12+ characters)");
  else warnings.push("Use at least 12–16 characters.");

  if (hasLower && hasUpper) passedChecks.push("Mixes uppercase and lowercase letters");
  else warnings.push("Add both uppercase and lowercase letters.");

  if (hasDigit) passedChecks.push("Includes numbers");
  else warnings.push("Include at least one number.");

  if (hasSymbol) passedChecks.push("Includes special symbols");
  else warnings.push("Add symbols (!@#$%^&*) to dramatically increase entropy.");

  const lower = password.toLowerCase();
  const isCommon = COMMON_WEAK_PATTERNS.some(p => lower.includes(p));
  if (isCommon) {
    warnings.push("Contains a widely breached or dictionary word pattern.");
  }

  if (/(.)\1{2,}/.test(password)) {
    warnings.push("Avoid repeating the same character three or more times.");
  }

  if (/(012|123|234|345|456|567|678|789|abc|bcd|cde|qwe|asd|zxc)/i.test(password)) {
    warnings.push("Contains sequential keyboard or numeric patterns.");
  }

  if (currentHash && priorHashSet.has(currentHash)) {
    warnings.push("Reused password warning: you already tested this exact password in this session. Never reuse passwords across accounts.");
  }

  let score = Math.min(100, Math.round((entropyBits / 90) * 100));
  if (isCommon) score = Math.min(score, 22);
  if (password.length < 8) score = Math.min(score, 25);
  if (currentHash && priorHashSet.has(currentHash)) score = Math.max(0, score - 20);

  const label: PasswordStrengthResult["label"] =
    score >= 85 ? "Very Strong" : score >= 65 ? "Strong" : score >= 45 ? "Fair" : score >= 25 ? "Weak" : "Very Weak";

  const crackEstimate =
    entropyBits < 28
      ? "Seconds"
      : entropyBits < 42
        ? "Hours to days"
        : entropyBits < 60
          ? "Months to years"
          : entropyBits < 80
            ? "Centuries"
            : "Millions of years+";

  return { score, label, entropyBits, crackEstimate, warnings, passedChecks };
}

export function generateSecurePassword(options: {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}): string {
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const nums = "23456789";
  const syms = "!@#$%^&*()-_=+[]{}";

  let charset = "";
  const required: string[] = [];
  if (options.lowercase) {
    charset += lower;
    required.push(lower);
  }
  if (options.uppercase) {
    charset += upper;
    required.push(upper);
  }
  if (options.numbers) {
    charset += nums;
    required.push(nums);
  }
  if (options.symbols) {
    charset += syms;
    required.push(syms);
  }
  if (!charset) {
    charset = lower + upper + nums;
    required.push(lower, upper, nums);
  }

  const len = Math.max(8, Math.min(64, options.length));
  const rand = new Uint32Array(len);
  window.crypto.getRandomValues(rand);

  const chars: string[] = [];
  for (let i = 0; i < len; i++) {
    const source = i < required.length ? required[i] : charset;
    chars.push(source[rand[i] % source.length]);
  }

  // Fisher-Yates shuffle using crypto randomness
  const shuffleRand = new Uint32Array(len);
  window.crypto.getRandomValues(shuffleRand);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = shuffleRand[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/* -------------------------------------------------------------------------- */
/* 12. Browser Privacy Protection (Tracker Inspector + MV3 Extension Bundle)  */
/* -------------------------------------------------------------------------- */

export const KNOWN_TRACKERS = [
  { host: "doubleclick.net", category: "Cross-site Advertising", risk: "High" as const },
  { host: "google-analytics.com", category: "Behavioral Analytics", risk: "Moderate" as const },
  { host: "connect.facebook.net", category: "Social Tracking Pixel", risk: "High" as const },
  { host: "pixel.facebook.com", category: "Conversion Pixel", risk: "High" as const },
  { host: "ads.twitter.com", category: "Ad Retargeting", risk: "High" as const },
  { host: "hotjar.com", category: "Session Replay", risk: "High" as const },
  { host: "mixpanel.com", category: "Event Fingerprinting", risk: "Moderate" as const },
  { host: "criteo.com", category: "Ad Broker", risk: "High" as const },
  { host: "taboola.com", category: "Content Ad Network", risk: "Moderate" as const },
  { host: "tiktok.com", category: "Social Pixel", risk: "High" as const }
];

export function inspectBrowserPrivacyContext(targetUrlOrScripts: string) {
  const text = targetUrlOrScripts.toLowerCase();
  const detected = KNOWN_TRACKERS.filter(t => text.includes(t.host));

  const currentCookies =
    typeof document !== "undefined" && document.cookie
      ? document.cookie.split(";").map(c => c.trim().split("=")[0]).filter(Boolean)
      : [];

  const localStorageKeys =
    typeof window !== "undefined"
      ? Object.keys(window.localStorage || {}).length
      : 0;

  const doNotTrack =
    typeof navigator !== "undefined" &&
    (navigator.doNotTrack === "1" ||
      (typeof window !== "undefined" && (window as unknown as { doNotTrack?: string }).doNotTrack === "1"));

  return {
    detectedTrackers: detected,
    currentCookieCount: currentCookies.length,
    cookieNames: currentCookies.slice(0, 12),
    localStorageKeys,
    doNotTrack,
    recommendations: [
      !doNotTrack ? "Enable Global Privacy Control (GPC) or Do Not Track in browser privacy settings." : "Do Not Track header is enabled on this browser.",
      detected.length > 0
        ? `Block ${detected.length} detected third-party tracker domain(s) using the PrivacyShield Manifest V3 extension.`
        : "Install the PrivacyShield Chrome/Edge extension to monitor third-party tracking scripts across tabs.",
      "Enable third-party cookie blocking and clear site storage periodically for shopping and social domains."
    ]
  };
}

export function buildBrowserExtensionManifestBundle() {
  const manifestJson = {
    manifest_version: 3,
    name: "PrivacyShield Browser Guard",
    version: "1.0.0",
    description: "Detects third-party trackers, inspects site cookies, and suggests privacy protections.",
    permissions: ["cookies", "activeTab", "storage"],
    host_permissions: ["<all_urls>"],
    action: {
      default_title: "PrivacyShield Guard",
      default_popup: "popup.html"
    },
    background: {
      service_worker: "background.js"
    }
  };

  const backgroundJs = `const TRACKERS = ${JSON.stringify(KNOWN_TRACKERS.map(t => t.host))};
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "INSPECT_TAB" && msg.url) {
    chrome.cookies.getAll({ url: msg.url }, (cookies) => {
      const thirdParty = cookies.filter(c => TRACKERS.some(t => c.domain.includes(t)));
      sendResponse({ totalCookies: cookies.length, trackerCookies: thirdParty.length });
    });
    return true;
  }
});`;

  const popupHtml = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>PrivacyShield Guard</title>
<style>body{font-family:system-ui;background:#090f1a;color:#eef3fb;padding:14px;width:280px;margin:0}h1{font-size:15px;margin:0 0 8px;color:#22bfa9}p{font-size:12px;color:#93a4bc;margin:6px 0}</style>
</head>
<body>
  <h1>PrivacyShield Guard</h1>
  <p id="status">Inspecting active tab cookies and trackers...</p>
  <script src="popup.js"></script>
</body>
</html>`;

  const popupJs = `chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  if (!tab || !tab.url) return;
  chrome.runtime.sendMessage({ type: "INSPECT_TAB", url: tab.url }, (res) => {
    const el = document.getElementById("status");
    if (!res) { el.textContent = "Unable to inspect this page."; return; }
    el.textContent = "Cookies: " + res.totalCookies + " | Known tracker cookies: " + res.trackerCookies;
  });
});`;

  return {
    readme:
      "Unpack these 4 files (manifest.json, background.js, popup.html, popup.js) into one folder, open chrome://extensions, enable Developer Mode, and click 'Load unpacked'.",
    files: {
      "manifest.json": JSON.stringify(manifestJson, null, 2),
      "background.js": backgroundJs,
      "popup.html": popupHtml,
      "popup.js": popupJs
    }
  };
}
