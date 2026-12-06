export type RagArticle = {
  id: string;
  title: string;
  category:
    | "Phishing & Scams"
    | "Account & MFA Security"
    | "Privacy & Data Laws"
    | "Mobile & Browser Privacy"
    | "Incident Recovery"
    | "Network & URL Safety";
  source: string;
  updatedAt: string;
  tags: string[];
  summary: string;
  content: string;
  keyTakeaways: string[];
};

export type RagRetrievedChunk = {
  id: string;
  title: string;
  category: RagArticle["category"];
  source: string;
  relevanceScore: number;
  snippet: string;
  keyTakeaways: string[];
};

export const CYBERSECURITY_KNOWLEDGE_BASE: RagArticle[] = [
  {
    id: "kb-phishing-social-engineering",
    title: "Detecting Phishing, Smishing & WhatsApp UPI Scams",
    category: "Phishing & Scams",
    source: "CERT-In & OWASP Anti-Phishing Guidance",
    updatedAt: "2026-10-15",
    tags: ["phishing", "smishing", "whatsapp", "otp", "kyc", "upi", "scam", "email", "spoofing", "social engineering"],
    summary:
      "How attackers combine urgency, lookalike domains, and fake KYC or parcel alerts to steal credentials and one-time passwords.",
    content:
      "Phishing attacks use psychological pressure such as 'account suspended in 2 hours', 'KYC expired', or 'unexpected refund' to bypass careful judgment. Never enter a UPI PIN or share a 6-digit OTP to receive money — OTPs and PINs are strictly for authorizing outgoing actions. Inspect the full sender domain rather than the display name, and look for homoglyph substitutions (like paypa1 or rnicrosoft), raw IP addresses, or low-trust free TLDs. Always navigate independently via the official mobile app or a saved bookmark instead of tapping message links.",
    keyTakeaways: [
      "Legitimate banks and support teams never ask for OTPs, CVV numbers, or UPI PINs.",
      "Verify urgent alerts by opening the official app directly instead of clicking links.",
      "Check the exact root domain behind shortened URLs or lookalike subdomains."
    ]
  },
  {
    id: "kb-passkeys-mfa",
    title: "Phishing-Resistant MFA, Passkeys & Password Hygiene",
    category: "Account & MFA Security",
    source: "NIST SP 800-63B Digital Identity Guidelines",
    updatedAt: "2026-11-01",
    tags: ["password", "mfa", "2fa", "passkey", "fido2", "totp", "authenticator", "sim swap", "credential stuffing", "entropy"],
    summary:
      "Why passkeys and authenticator apps outperform SMS OTPs, and how unique 14+ character passwords stop credential stuffing.",
    content:
      "Password reuse is the single fastest path to multi-account compromise through automated credential stuffing after third-party data breaches. Use a unique, randomly generated password of at least 14–16 characters (or a 4-word random passphrase) stored in an encrypted password manager. For Multi-Factor Authentication (MFA), prioritize FIDO2 Passkeys or hardware security keys, which cryptographically bind authentication to the real domain and defeat phishing sites. If passkeys are unavailable, use a TOTP authenticator app rather than SMS codes, which remain vulnerable to SIM-swap attacks. Save backup recovery codes offline in a secure location.",
    keyTakeaways: [
      "FIDO2 Passkeys are phishing-resistant because they verify the website origin cryptographically.",
      "Prefer TOTP authenticator apps over SMS codes to defend against SIM swapping.",
      "Never reuse passwords across email, banking, and social accounts."
    ]
  },
  {
    id: "kb-malicious-urls-dns",
    title: "Analyzing Suspicious URLs, Typosquatting & Transport Security",
    category: "Network & URL Safety",
    source: "OWASP Transport Layer & URL Security Cheatsheet",
    updatedAt: "2026-09-28",
    tags: ["url", "link", "https", "tls", "hsts", "csp", "typosquatting", "redirect", "punycode", "homograph", "domain"],
    summary:
      "Structural warning signs in malicious links, why HTTPS alone does not prove legitimacy, and key browser security headers.",
    content:
      "Modern phishing kits routinely obtain free TLS certificates, so the browser padlock (HTTPS) only proves encrypted transit — not that the website owner is trustworthy. Always read the registrable domain right before the first single slash (/). Attackers abuse deeply nested subdomains like 'login.bank-official.verify-user.xyz' where the true owner is 'verify-user.xyz'. Watch for punycode ('xn--'), '@' symbols in URLs that hide the real host, raw IPv4 addresses, and chained URL shorteners. Strong legitimate sites also deploy HTTP Strict Transport Security (HSTS), Content Security Policy (CSP), and X-Content-Type-Options headers.",
    keyTakeaways: [
      "HTTPS encrypts traffic but does not guarantee a website is legitimate.",
      "The real domain is immediately before the first single '/', not the leftmost subdomain.",
      "Be cautious of punycode (xn--), IP-based URLs, '@' tricks, and unknown shorteners."
    ]
  },
  {
    id: "kb-dpdp-gdpr-privacy",
    title: "Your Data Rights Under India DPDP Act 2023 & EU GDPR",
    category: "Privacy & Data Laws",
    source: "DPDP Act 2023 & EU GDPR Principles Reference",
    updatedAt: "2026-10-20",
    tags: ["dpdp", "gdpr", "privacy", "consent", "erasure", "data minimization", "policy", "rights", "retention", "pii"],
    summary:
      "Core personal data rights including informed consent, purpose limitation, data minimization, withdrawal of consent, and erasure.",
    content:
      "Both India's Digital Personal Data Protection (DPDP) Act and the EU General Data Protection Regulation (GDPR) require organizations to provide clear, plain-language notices before collecting personal data. Consent must be free, specific, informed, unconditional, and unambiguous — pre-ticked boxes or bundled dark patterns violate modern privacy standards. Users hold the right to access a summary of stored personal data, request correction of inaccurate records, withdraw consent as easily as it was given, and request erasure when the original purpose is fulfilled. Under DPDP, organizations must also provide a reachable Grievance Officer / Data Protection contact.",
    keyTakeaways: [
      "Data minimization: share only fields strictly required for the service.",
      "You have the right to withdraw consent and request deletion of unneeded accounts.",
      "Watch for privacy policies claiming 'indefinite retention' or unrestricted data-broker sales."
    ]
  },
  {
    id: "kb-mobile-browser-hardening",
    title: "Mobile OS & Browser Privacy Hardening Checklist",
    category: "Mobile & Browser Privacy",
    source: "Personal Endpoint Hardening Standard",
    updatedAt: "2026-11-05",
    tags: ["mobile", "android", "ios", "permissions", "location", "camera", "microphone", "cookies", "trackers", "browser", "dns"],
    summary:
      "Practical settings to block cross-site trackers, limit background location harvesting, and reduce browser fingerprinting.",
    content:
      "Mobile apps frequently request background location, contacts, SMS, or photo library access far beyond their core function. Set location permissions to 'While Using the App' or 'Approximate' unless turn-by-turn navigation requires precision. Disable personalized advertising IDs in Android and iOS privacy settings. In desktop and mobile browsers, block third-party cookies, enable HTTPS-Only Mode, turn on Enhanced Tracking Protection, and configure DNS-over-HTTPS (DoH) to prevent local Wi-Fi operators from logging browsing domains. Audit installed browser extensions quarterly and remove unused ones with 'read all website data' permissions.",
    keyTakeaways: [
      "Audit Location, Camera, Microphone, and Contacts permissions monthly.",
      "Enable HTTPS-Only Mode, third-party cookie blocking, and DNS-over-HTTPS.",
      "Minimize browser extensions because each extension can inspect visited pages."
    ]
  },
  {
    id: "kb-incident-account-takeover",
    title: "Rapid Recovery Playbook for Compromised Accounts & Scams",
    category: "Incident Recovery",
    source: "NIST Incident Response & Consumer Recovery Playbook",
    updatedAt: "2026-11-12",
    tags: ["incident", "hacked", "breach", "compromised", "recovery", "session", "revoke", "bank", "fraud", "cybercrime", "1930"],
    summary:
      "The exact order of containment steps when an account is hacked, credentials leak in a breach, or a phishing link was clicked.",
    content:
      "When an account is compromised, act in strict priority order: (1) Secure your primary email account first, because attackers use it to reset other accounts; (2) Change the compromised password from a clean, trusted device to a brand-new unique password; (3) Sign out / revoke all active sessions and remove unfamiliar OAuth connected apps or email forwarding rules; (4) Enable Passkey or TOTP MFA immediately; (5) For financial or UPI fraud in India, immediately call the National Cybercrime Helpline (1930) or report at cybercrime.gov.in and freeze affected cards through your bank's official helpline. Preserve screenshots and transaction IDs as evidence.",
    keyTakeaways: [
      "Always secure your primary email and check for hidden forwarding rules first.",
      "Revoke all active device sessions and untrusted third-party OAuth tokens.",
      "For financial fraud, contact your bank immediately and report to local cybercrime authorities (e.g., 1930 in India)."
    ]
  },
  {
    id: "kb-data-breach-response",
    title: "Understanding Data Breaches, Credential Leaks & Identity Protection",
    category: "Account & MFA Security",
    source: "Breach Notification & Identity Defense Guide",
    updatedAt: "2026-10-30",
    tags: ["breach", "leak", "hibp", "dark web", "email", "identity theft", "credit freeze", "alias"],
    summary:
      "How to assess what fields leaked in a breach, prevent cascading takeovers, and use email aliases to contain future exposure.",
    content:
      "A third-party data breach exposes records stored by a service you signed up for—ranging from email addresses and hashed passwords to phone numbers and physical addresses. First check which specific fields were exposed. If passwords were included, immediately replace that password everywhere it was reused. If phone numbers or addresses leaked, expect heightened targeted phishing (spear phishing) referencing those real details to sound authentic. Using unique email aliases per service lets you identify which company leaked or sold your address and shut down spam instantly.",
    keyTakeaways: [
      "Leaked real details (name, phone, address) are often reused by scammers in follow-up phishing.",
      "Rotate any password shared with the breached site and enable MFA.",
      "Use email aliases for shopping and newsletter sign-ups to limit breach blast radius."
    ]
  },
  {
    id: "kb-public-wifi-zero-trust",
    title: "Public Wi-Fi Safety, Zero-Trust Sessions & Device Encryption",
    category: "Network & URL Safety",
    source: "Zero-Trust Personal Security Framework",
    updatedAt: "2026-11-18",
    tags: ["wifi", "vpn", "encryption", "aes", "zero trust", "device", "lock", "bluetooth", "evil twin"],
    summary:
      "Defending against rogue public Wi-Fi hotspots, enforcing full-disk encryption, and applying Zero-Trust habits on personal devices.",
    content:
      "Public Wi-Fi networks at cafes and airports can host 'Evil Twin' hotspots or captive-portal credential traps. Avoid performing sensitive banking over open networks unless using your mobile cellular hotspot or a trustworthy encrypted VPN. Keep full-disk encryption (BitLocker on Windows, FileVault on macOS, default hardware encryption on iOS/Android) enabled with a strong device PIN or passphrase. Apply Zero-Trust principles personally: verify every login prompt, never approve unexpected MFA push notifications ('MFA fatigue attacks'), keep OS and browser auto-updates enabled, and lock local vaults whenever stepping away.",
    keyTakeaways: [
      "Never approve an unexpected MFA push notification — deny it and change your password.",
      "Prefer your cellular hotspot or a trusted VPN over open public Wi-Fi for sensitive logins.",
      "Keep automatic OS security patches and full-disk device encryption enabled."
    ]
  }
];

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "what", "how", "can", "are",
  "you", "your", "about", "into", "when", "where", "should", "would", "could", "have",
  "has", "had", "not", "but", "was", "were", "will", "their", "they", "them", "our"
]);

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, " ")
    .split(/\s+/)
    .filter(token => token.length >= 2 && !STOP_WORDS.has(token));
}

export function retrieveKnowledgeChunks(
  query: string,
  options?: { category?: string; topK?: number }
): RagRetrievedChunk[] {
  const topK = Math.max(1, Math.min(6, options?.topK ?? 3));
  const pool =
    options?.category && options.category !== "All"
      ? CYBERSECURITY_KNOWLEDGE_BASE.filter(a => a.category === options.category)
      : CYBERSECURITY_KNOWLEDGE_BASE;

  const queryLower = query.trim().toLowerCase();
  const queryTokens = tokenize(query);

  if (queryTokens.length === 0) {
    return pool.slice(0, topK).map(article => ({
      id: article.id,
      title: article.title,
      category: article.category,
      source: article.source,
      relevanceScore: 70,
      snippet: article.summary,
      keyTakeaways: article.keyTakeaways
    }));
  }

  // Compute IDF across corpus
  const docCount = CYBERSECURITY_KNOWLEDGE_BASE.length;
  const df = new Map<string, number>();
  for (const token of new Set(queryTokens)) {
    let count = 0;
    for (const art of CYBERSECURITY_KNOWLEDGE_BASE) {
      const hay = `${art.title} ${art.tags.join(" ")} ${art.summary} ${art.content}`.toLowerCase();
      if (hay.includes(token)) count += 1;
    }
    df.set(token, count);
  }

  const scored = pool.map(article => {
    const titleLower = article.title.toLowerCase();
    const tagsLower = article.tags.map(t => t.toLowerCase());
    const bodyLower = `${article.summary} ${article.content} ${article.keyTakeaways.join(" ")}`.toLowerCase();

    let rawScore = 0;
    for (const token of queryTokens) {
      const idf = Math.log((docCount + 1) / ((df.get(token) ?? 0) + 1)) + 1;
      if (titleLower.includes(token)) rawScore += 4.5 * idf;
      if (tagsLower.some(tag => tag === token || tag.includes(token))) rawScore += 4.0 * idf;
      if (bodyLower.includes(token)) rawScore += 1.8 * idf;
    }

    if (queryLower.length >= 4 && (titleLower.includes(queryLower) || bodyLower.includes(queryLower))) {
      rawScore += 6;
    }

    // Find best matching sentence for snippet
    const sentences = article.content.split(/(?<=[.!?])\s+/);
    let bestSentence = article.summary;
    let bestSentenceHits = -1;
    for (const sentence of sentences) {
      const sLower = sentence.toLowerCase();
      const hits = queryTokens.filter(t => sLower.includes(t)).length;
      if (hits > bestSentenceHits) {
        bestSentenceHits = hits;
        bestSentence = sentence;
      }
    }

    return {
      article,
      rawScore,
      snippet: bestSentence
    };
  });

  scored.sort((a, b) => b.rawScore - a.rawScore);
  const maxRaw = Math.max(scored[0]?.rawScore ?? 0, 1);

  const matched = scored.filter(s => s.rawScore > 0).slice(0, topK);
  const finalSelection = matched.length > 0 ? matched : scored.slice(0, Math.min(2, topK));

  return finalSelection.map(entry => ({
    id: entry.article.id,
    title: entry.article.title,
    category: entry.article.category,
    source: entry.article.source,
    relevanceScore:
      entry.rawScore > 0
        ? Math.min(99, Math.max(42, Math.round((entry.rawScore / maxRaw) * 96)))
        : 35,
    snippet: entry.snippet,
    keyTakeaways: entry.article.keyTakeaways
  }));
}

export function buildRagFallbackAnswer(query: string, chunks: RagRetrievedChunk[]): string {
  if (chunks.length === 0) {
    return "No directly matching articles were found in the local cybersecurity knowledge base. Try rephrasing your question with terms like phishing, passkeys, DPDP, URL safety, or incident recovery.";
  }
  const lines = chunks.map(
    (c, idx) =>
      `[${idx + 1}] ${c.title} (${c.source}): ${c.snippet} Key action: ${c.keyTakeaways[0] || "Follow verified security practices."}`
  );
  return `Based on ${chunks.length} verified knowledge base source(s) for "${query}":\n\n${lines.join("\n\n")}`;
}
