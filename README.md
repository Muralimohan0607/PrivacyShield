# PrivacyShield – AI-Powered Personal Cybersecurity Protection Platform (PWA)

PrivacyShield is a full-stack **Personal Cybersecurity Protection Platform** and installable **Progressive Web App (PWA)** built with **React, TypeScript, Vite, Express, Firebase, and the Google Gemini API**. It runs natively as a standalone desktop or mobile app across **Windows, macOS, Linux, Android, and iOS** while keeping all sensitive cryptographic operations local and all AI API keys strictly server-side.

---

## Core Modules (All 15+ Platform Capabilities)

1. **AI Cyber Threat Analyzer (XAI)** — Analyzes suspicious Emails, SMS, and WhatsApp messages with a calibrated `0–100` risk score (`0–30 Low`, `31–60 Medium`, `61–80 High`, `81–100 Critical`), weighted indicators, and Explainable AI (*Detected Indicators*, *Why Dangerous*, *Next Steps*).
2. **Malicious URL Scanner (XAI)** — Detects plain HTTP, lookalike/typosquatted domains, punycode (`xn--`), raw IPs, `@` tricks, and risky redirects, plus optional **consent-gated** live HTTP security header inspection (`HSTS`, `CSP`, `X-Frame-Options`).
3. **Password Strength Checker (100% Local)** — Evaluates password entropy, character classes, reuse fingerprints, and generates cryptographically random passwords strictly in browser memory. Plaintext passwords are never stored or transmitted.
4. **Data Breach Awareness Module** — Checks email exposure against the local Breach Advisory Directory or optional **consent-gated** live Have I Been Pwned API v3 (`HIBP_API_KEY`), with step-by-step recovery guidance.
5. **Multilingual Voice-Enabled AI Security Copilot** — Conversational assistant supporting **25 languages** (English, all 22 scheduled Indian languages, Spanish, French), hands-free voice input (MediaRecorder + Gemini transcription + browser speech fallback), spoken voice replies (Gemini TTS + local browser speech), Copilot focus modes (*Account Protection*, *Privacy Settings*, *Incident Recovery*), and automatic RAG citation grounding.
6. **Privacy Audit & Security Checklist** — Interactive audit checklist, AES-256-GCM encrypted Personal Data Vault, and GDPR / India DPDP Act 2023 compliance analyzer.
7. **Cybersecurity Quiz with Difficulty Levels** — Built-in offline-capable **Beginner, Intermediate, and Advanced** question banks across Phishing, Password/MFA, Mobile Privacy, and Incident Recovery, plus custom Gemini-generated quizzes in 25 languages.
8. **AI Incident Response Assistant** — Calm, prioritized containment and recovery playbooks for compromised accounts, financial/UPI fraud, phishing clicks, and lost devices.
9. **Smart Security Notifications** — Threshold-based real-time alerts with deduplication, review sheet, one-click Dismiss / Dismiss All, and chronological audit log.
10. **RAG-Powered Cybersecurity Knowledge Base** — Local TF-IDF / BM25 retrieval over curated OWASP, NIST, CERT-In, GDPR, and DPDP playbooks paired with Gemini source-grounded synthesis and inline citations (`[1]`, `[2]`), cached offline via Workbox.
11. **Personal Security Dashboard** — Modern dark cybersecurity command center with collapsible desktop navigation sidebar, Security Score Ring, interactive SVG Risk Trend & Threat Statistics charts, Recent Security Activities feed, Privacy Audit progress, and Dark/Light theme toggle.
12. **Personalized Cybersecurity Learning Path** — Adaptive 4-stage training roadmap dynamically shaped by your security risk score, quiz results, Phishing Lab accuracy, and Privacy Audit completion.
13. **Downloadable PDF Security Reports** — Visual PDF reports generated with `jsPDF` including security scores, risk factors, vault inventory, and recommendations, plus JSON export.
14. **AI Phishing Simulation Lab** — Safe fictional SMS, Email, and WhatsApp training drills using RFC 2606 `.invalid` domains (zero real credential collection) with interactive red-flag detection grading and XAI breakdowns.
15. **Advanced PWA Offline Capabilities** — `vite-plugin-pwa` + Workbox precaching, `StaleWhileRevalidate` runtime caching for Knowledge Base articles and Threat Intel feeds, offline status indicator, compliant PNG + maskable icons, and in-app **Install App** / iOS install guide.

---

## Project Structure

```text
├── server.ts                   # Express API server, rate limiter, Gemini proxy, RAG & security routes
├── server/
│   ├── securityEngines.ts      # Risk engine, XAI, URL scanner, breach/PII/compliance engines, phishing drills
│   └── ragKnowledgeBase.ts     # Curated cybersecurity corpus & TF-IDF/BM25 retrieval engine
├── client/src/
│   ├── App.tsx                 # Main SPA, desktop sidebar, dashboard, vault, voice copilot, auth & settings
│   ├── SecurityTools.tsx       # 16-tool Security Suite with consent-gated external scans
│   ├── AiSecurityModules.tsx   # XAI panel, RAG Knowledge Base, Quiz & Learning Path, Phishing Sim Lab
│   ├── AnalyticsAndAdmin.tsx   # Interactive SVG charts, Zero-Trust panel, Alerts/Audit, Org Admin
│   ├── PwaControls.tsx         # Install prompt hook/button & offline connectivity banner
│   ├── cryptoVault.ts          # Client-side AES-256-GCM encryption & local password strength engine
│   ├── firebase.ts             # Firebase Auth & owner-scoped Firestore persistence
│   ├── reportPdf.ts            # Visual PDF report builder (jsPDF)
│   └── styles.css              # Responsive Dark/Light cybersecurity theme tokens & layouts
├── public/                     # PWA icons (192, 512, maskable, apple-touch-icon), robots.txt
├── vite.config.ts              # Vite + VitePWA manifest & Workbox offline caching rules
├── firestore.rules             # Owner-scoped Firestore RBAC security rules
└── .env.example                # Environment variable template (never commit .env)
```

---

## Setup & Installation (Windows / macOS / Linux)

**Prerequisites:** Node.js 20+ and npm.

1. **Install dependencies:**
   ```bash
   npm install
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
   Set your keys inside `.env` (server-side only):
   ```env
   PORT=3000
   GEMINI_API_KEY=your_gemini_api_key
   AI_ASSISTANT_API_KEY=
   HIBP_API_KEY=
   ALLOWED_ORIGINS=
   ```
3. **Run in development mode:**
   ```bash
   npm run dev
   ```
   Or double-click **`Launch-PrivacyShield.bat`** on Windows. Open **http://localhost:3000**.
4. **Build and run in production mode:**
   ```bash
   npm run build
   NODE_ENV=production npm start
   ```

---

## External API Configuration Guide

| Feature | External API Required? | Configuration | Offline / Local Behavior |
| :--- | :--- | :--- | :--- |
| AI Security Copilot, Voice Transcription/TTS, RAG Synthesis, Custom AI Quizzes, AI Phishing Drills | **Yes (Gemini API)** | Set `GEMINI_API_KEY` or `AI_ASSISTANT_API_KEY` in `.env` or AI Studio **Settings > Secrets** | Curated drills, offline quizzes, local RAG retrieval, and browser speech synthesis remain available |
| Live Data Breach Lookup | **Optional (HIBP v3)** | Set `HIBP_API_KEY` in `.env` and enable the in-app **External breach API consent** toggle | Runs against the local Breach Advisory Directory |
| Live URL Header Inspection | **No API key (Consent-gated)** | Check **External header probe consent** in URL Scanner | Runs 100% local URL heuristic analysis when unchecked |
| Password Checker, AES-256-GCM Vault, Privacy Audit, Offline Knowledge Base | **None (100% Local)** | No keys needed | Fully functional offline |

---

## Security & Privacy Safeguards

- **Server-Side API Keys Only**: All Gemini and HIBP credentials live strictly in server-side `process.env` and never enter frontend bundles.
- **API Rate Limiting & Input Validation**: Sliding-window per-IP rate limiting on `/api/*` (stricter tier on AI routes) and strict `zod` schema validation on every endpoint.
- **Consent-Gated External Scans & SSRF Protection**: Outbound URL header probes, footprint checks, and live breach lookups require explicit user consent; private/loopback/metadata IP ranges and unsafe redirects are blocked.
- **Zero Plaintext Credential Storage**: Password strength analysis runs exclusively in browser memory; sensitive Vault notes support client-side AES-256-GCM encryption.
- **Owner-Scoped Cloud Storage**: Firebase Authentication + owner-scoped Firestore rules protect synced records, with Admin RBAC for organizational governance.

---

## Cross-Platform PWA Installation

- **Windows / macOS / Linux (Chrome / Edge)**: Click **Install App** in the top bar or browser address bar to install as a standalone window launchable by typing **PrivacyShield**.
- **Android (Chrome)**: Tap **Install App** or choose **Add to Home screen**.
- **iOS / iPadOS (Safari)**: Tap **Install on iOS** (or **Share → Add to Home Screen**).
