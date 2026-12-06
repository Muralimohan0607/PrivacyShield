import { useEffect, useState } from "react";
import {
  FileText, Upload, LifeBuoy, Radar, GraduationCap, Activity,
  Sparkles, Check, Download, RefreshCw, AlertTriangle, ShieldCheck,
  BookOpen, Search, Compass, Award
} from "lucide-react";
import type { CloudAuditLog, CloudSession } from "./firebase";
import { triggerBlobDownload } from "./reportPdf";

export const SUPPORTED_LANGUAGES = [
  { id: "English", label: "English", speechLang: "en-IN" },
  { id: "Hindi", label: "हिन्दी (Hindi)", speechLang: "hi-IN" },
  { id: "Kannada", label: "ಕನ್ನಡ (Kannada)", speechLang: "kn-IN" },
  { id: "Tamil", label: "தமிழ் (Tamil)", speechLang: "ta-IN" },
  { id: "Telugu", label: "తెలుగు (Telugu)", speechLang: "te-IN" },
  { id: "Malayalam", label: "മലയാളം (Malayalam)", speechLang: "ml-IN" },
  { id: "Marathi", label: "मराठी (Marathi)", speechLang: "mr-IN" },
  { id: "Bengali", label: "বাংলা (Bengali)", speechLang: "bn-IN" },
  { id: "Gujarati", label: "ગુજરાતી (Gujarati)", speechLang: "gu-IN" },
  { id: "Punjabi", label: "ਪੰਜਾਬੀ (Punjabi)", speechLang: "pa-IN" },
  { id: "Odia", label: "ଓଡ଼ିଆ (Odia)", speechLang: "or-IN" },
  { id: "Assamese", label: "অসমীয়া (Assamese)", speechLang: "as-IN" },
  { id: "Urdu", label: "اردو (Urdu)", speechLang: "ur-IN" },
  { id: "Konkani", label: "कोंकणी (Konkani)", speechLang: "kok-IN" },
  { id: "Manipuri", label: "মৈতৈলোন্ (Manipuri)", speechLang: "mni-IN" },
  { id: "Nepali", label: "नेपाली (Nepali)", speechLang: "ne-IN" },
  { id: "Sanskrit", label: "संस्कृतम् (Sanskrit)", speechLang: "sa-IN" },
  { id: "Sindhi", label: "سنڌي (Sindhi)", speechLang: "sd-IN" },
  { id: "Kashmiri", label: "کٲشُر (Kashmiri)", speechLang: "ks-IN" },
  { id: "Maithili", label: "मैथिली (Maithili)", speechLang: "mai-IN" },
  { id: "Dogri", label: "डोगरी (Dogri)", speechLang: "doi-IN" },
  { id: "Bodo", label: "बर' (Bodo)", speechLang: "brx-IN" },
  { id: "Santali", label: "ᱥᱟᱱᱛᱟᱲᱤ (Santali)", speechLang: "sat-IN" },
  { id: "Spanish", label: "Español (Spanish)", speechLang: "es-ES" },
  { id: "French", label: "Français (French)", speechLang: "fr-FR" }
] as const;

export type SupportedLanguage = (typeof SUPPORTED_LANGUAGES)[number]["id"];

const toneOf = (level: string) =>
  level === "Critical" || level === "High Suspicion"
    ? "critical"
    : level === "High" || level === "Review Recommended"
      ? "high"
      : level === "Moderate"
        ? "moderate"
        : "low";

/* -------------------------------------------------------------------------- */
/* 6. AI Privacy Policy Explainer (PDF Upload + Plain-Language Breakdown)     */
/* -------------------------------------------------------------------------- */
export function PolicyPdfExplainerTool({
  language,
  onLanguageChange,
  onRecordAudit,
  onToast
}: {
  language: SupportedLanguage;
  onLanguageChange: (lang: SupportedLanguage) => void;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
  onToast: (msg: string) => void;
}) {
  const [policyText, setPolicyText] = useState("");
  const [pdfBase64, setPdfBase64] = useState<string | null>(null);
  const [fileName, setFileName] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    fileName: string;
    language: string;
    structured: {
      plainSummary: string;
      riskLevel: string;
      complianceScore: number;
      dataCollected: string[];
      sharingPractices: string[];
      concerns: string[];
      recommendations: string[];
    } | null;
    aiExplanation: string | null;
    aiError: string | null;
  } | null>(null);

  function handlePdfSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    if (file.type !== "application/pdf" && !file.name.toLowerCase().endsWith(".pdf")) {
      setError("Please upload a valid PDF (.pdf) file or paste text below.");
      return;
    }
    if (file.size > 4 * 1024 * 1024) {
      setError("PDF must be 4 MB or smaller.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = typeof reader.result === "string" ? reader.result : "";
      const base64 = dataUrl.includes(",") ? dataUrl.split(",")[1] : dataUrl;
      setPdfBase64(base64);
      setFileName(file.name);
      onToast(`Attached ${file.name}`);
    };
    reader.readAsDataURL(file);
  }

  async function handleExplain(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await fetch("/api/policy/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          policyText: policyText.trim() || undefined,
          pdfBase64: pdfBase64 || undefined,
          fileName: fileName || undefined,
          language
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Could not analyze privacy policy.");
      setResult(data);
      onRecordAudit("Privacy Policy Explained", "Privacy", `Explained ${data.fileName} (${language})`, "success");
      onToast("Policy breakdown ready");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not analyze privacy policy.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="screen-stack">
      <form className="app-card form-stack" onSubmit={handleExplain}>
        <div>
          <h1>AI Privacy Policy Explainer</h1>
          <p className="subtext">Upload a privacy policy PDF or paste legal terms to see what data is collected, shared, and any privacy red flags in plain language.</p>
        </div>

        {error && (
          <div className="inline-alert" role="alert" style={{ marginBottom: 0 }}>
            <div><strong>Notice</strong><p>{error}</p></div>
          </div>
        )}

        <div className="two-col-fields">
          <label className="secondary-btn full" style={{ cursor: "pointer" }}>
            <Upload size={16} />
            <span>{fileName ? `PDF: ${fileName.slice(0, 22)}` : "Upload Privacy Policy PDF"}</span>
            <input type="file" accept="application/pdf,.pdf" onChange={handlePdfSelect} hidden />
          </label>
          <label className="field">
            <span>Explanation language</span>
            <select value={language} onChange={e => onLanguageChange(e.target.value as SupportedLanguage)}>
              {SUPPORTED_LANGUAGES.map(l => (
                <option key={l.id} value={l.id}>{l.label}</option>
              ))}
            </select>
          </label>
        </div>

        <label className="field">
          <span>Or paste privacy policy excerpt</span>
          <textarea
            rows={5}
            value={policyText}
            onChange={e => setPolicyText(e.target.value)}
            placeholder="Paste terms here (or upload a PDF above)..."
          />
        </label>

        <div className="hero-actions" style={{ marginTop: "4px" }}>
          <button type="submit" className="primary-btn full-mobile" disabled={busy}>
            <FileText size={16} />
            <span>{busy ? "Summarizing policy..." : "Explain Privacy Policy"}</span>
          </button>
          <button
            type="button"
            className="secondary-btn full-mobile"
            onClick={() => {
              setPdfBase64(null);
              setFileName("Sample App Privacy Policy");
              setPolicyText(
                "We collect your email address, phone number, precise GPS location, device identifiers, and purchase history. We may share your personal data with advertising partners and affiliates for targeted marketing and retain records indefinitely without notice. Contact support@sampleapp.example for questions."
              );
            }}
          >
            Load sample policy
          </button>
        </div>
      </form>

      {result && (
        <section className="app-card form-stack">
          <div className="card-header" style={{ marginBottom: 0 }}>
            <div>
              <h2>{result.fileName}</h2>
              <p className="subtext">Language: {result.language}</p>
            </div>
            {result.structured && (
              <span className={`tone-text ${toneOf(result.structured.riskLevel)}`}>
                {result.structured.riskLevel} concern ({result.structured.complianceScore}% clarity)
              </span>
            )}
          </div>

          {result.aiExplanation && (
            <div className="ai-callout">
              <div className="meta-line" style={{ color: "var(--accent)", marginBottom: "6px" }}>
                <Sparkles size={14} />
                <span>Gemini Plain-Language Summary</span>
              </div>
              <p className="history-answer" style={{ color: "var(--text)" }}>{result.aiExplanation}</p>
            </div>
          )}

          {result.aiError && !result.aiExplanation && (
            <p className="subtext tone-text moderate">{result.aiError}</p>
          )}

          {result.structured && (
            <>
              <p className="body-muted" style={{ marginTop: 0 }}>{result.structured.plainSummary}</p>
              <div className="two-col-fields">
                <div className="tool-result-item">
                  <strong>Data Collected</strong>
                  {result.structured.dataCollected.map((d, i) => (
                    <p key={i} className="subtext">• {d}</p>
                  ))}
                </div>
                <div className="tool-result-item">
                  <strong>Data Sharing Practices</strong>
                  {result.structured.sharingPractices.map((s, i) => (
                    <p key={i} className="subtext">• {s}</p>
                  ))}
                </div>
              </div>
              <div className="tool-result-item">
                <strong className="tone-text high">Privacy Concerns Highlighted</strong>
                {result.structured.concerns.map((c, i) => (
                  <p key={i} className="subtext">• {c}</p>
                ))}
              </div>
            </>
          )}
        </section>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 7. AI Incident Response Assistant                                          */
/* -------------------------------------------------------------------------- */
export function IncidentResponseTool({
  language,
  onRecordAudit,
  onToast
}: {
  language: SupportedLanguage;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
  onToast: (msg: string) => void;
}) {
  const [scenario, setScenario] = useState("email_compromise");
  const [details, setDetails] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [responsePlan, setResponsePlan] = useState<{
    plan: {
      title: string;
      urgency: string;
      summary: string;
      immediateSteps: string[];
      recoverySteps: string[];
      mfaAndPasswordSteps: string[];
      checklist: { id: string; phase: string; task: string }[];
    };
    aiGuidance: string | null;
  } | null>(null);

  async function generatePlan(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await fetch("/api/incident/respond", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario, details, language })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Could not build incident response plan.");
      setResponsePlan(data);
      setCheckedIds([]);
      onRecordAudit("Incident Playbook Generated", "Incident Response", data.plan.title, "warning");
      onToast("Incident recovery checklist ready");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not generate recovery plan.");
    } finally {
      setBusy(false);
    }
  }

  function toggleTask(id: string) {
    setCheckedIds(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]));
  }

  const totalTasks = responsePlan?.plan.checklist.length || 0;
  const donePct = totalTasks ? Math.round((checkedIds.length / totalTasks) * 100) : 0;

  return (
    <div className="screen-stack">
      <form className="app-card form-stack" onSubmit={generatePlan}>
        <div>
          <h1>AI Incident Response Assistant</h1>
          <p className="subtext">Step-by-step account recovery, password & MFA lockdown, and an interactive response checklist after suspected compromise.</p>
        </div>
        {error && <div className="inline-alert" style={{ marginBottom: 0 }}><div><strong>Notice</strong><p>{error}</p></div></div>}
        <label className="field">
          <span>What happened?</span>
          <select value={scenario} onChange={e => setScenario(e.target.value)}>
            <option value="email_compromise">Email / Google Account Compromised</option>
            <option value="banking_fraud">Banking, Card, or UPI Fraud</option>
            <option value="social_hacked">Social Media Account Hacked</option>
            <option value="phishing_clicked">Clicked Phishing Link / Entered Password</option>
            <option value="device_malware">Device Malware or Spyware Suspected</option>
            <option value="breach_notice">Received Data Breach Notification</option>
          </select>
        </label>
        <label className="field">
          <span>Additional context (optional — never enter real passwords or OTPs)</span>
          <textarea
            rows={3}
            value={details}
            onChange={e => setDetails(e.target.value)}
            placeholder="Example: Received an unexpected login alert from another city..."
          />
        </label>
        <button type="submit" className="primary-btn full-mobile" disabled={busy}>
          <LifeBuoy size={16} />
          <span>{busy ? "Building recovery playbook..." : "Generate Recovery Plan"}</span>
        </button>
      </form>

      {responsePlan && (
        <section className="app-card form-stack">
          <div className="card-header" style={{ marginBottom: 0 }}>
            <div>
              <h2>{responsePlan.plan.title}</h2>
              <p className={`subtext tone-text ${toneOf(responsePlan.plan.urgency)}`}>Urgency: {responsePlan.plan.urgency}</p>
            </div>
            <button
              type="button"
              className="secondary-btn compact-btn"
              onClick={() => {
                const blob = new Blob([JSON.stringify({ ...responsePlan.plan, completedTasks: checkedIds }, null, 2)], { type: "application/json" });
                triggerBlobDownload(blob, `incident-checklist-${new Date().toISOString().slice(0, 10)}.json`);
                onToast("Incident checklist exported");
              }}
            >
              <Download size={14} />
              <span>Export</span>
            </button>
          </div>

          <p className="body-muted" style={{ marginTop: 0 }}>{responsePlan.plan.summary}</p>

          {responsePlan.aiGuidance && (
            <div className="ai-callout">
              <div className="meta-line" style={{ color: "var(--accent)", marginBottom: "6px" }}>
                <Sparkles size={14} />
                <span>AI Recovery Guidance</span>
              </div>
              <p className="history-answer" style={{ color: "var(--text)" }}>{responsePlan.aiGuidance}</p>
            </div>
          )}

          <div>
            <div className="meter-numbers">
              <strong>Checklist Progress ({donePct}%)</strong>
              <span className="tabular">{checkedIds.length}/{totalTasks} done</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${donePct}%` }} />
            </div>
            <div className="tap-list" style={{ marginTop: "8px" }}>
              {responsePlan.plan.checklist.map(item => {
                const done = checkedIds.includes(item.id);
                return (
                  <button key={item.id} type="button" className={done ? "tap-row completed" : "tap-row"} onClick={() => toggleTask(item.id)}>
                    <span className={done ? "check-box checked" : "check-box"}>{done && <Check size={14} />}</span>
                    <div className="row-body">
                      <span className="row-text">{item.task}</span>
                      <span className="meta-line">{item.phase} phase</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="two-col-fields">
            <div className="tool-result-item">
              <strong>Password & MFA Hardening</strong>
              {responsePlan.plan.mfaAndPasswordSteps.map((s, i) => <p key={i} className="subtext">• {s}</p>)}
            </div>
            <div className="tool-result-item">
              <strong>Account Recovery Guidance</strong>
              {responsePlan.plan.recoverySteps.map((s, i) => <p key={i} className="subtext">• {s}</p>)}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 10. AI Threat Intelligence Explainer                                       */
/* -------------------------------------------------------------------------- */
export function ThreatIntelligenceTool({
  language,
  onRecordAudit
}: {
  language: SupportedLanguage;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
}) {
  const [feed, setFeed] = useState<
    {
      id: string;
      name: string;
      category: string;
      severity: string;
      source: string;
      summary: string;
      indicators: string[];
      preventiveActions: string[];
    }[]
  >([]);
  const [indicator, setIndicator] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    analysis: {
      indicator: string;
      indicatorType: string;
      severity: string;
      observations: string[];
      preventiveActions: string[];
    };
    aiExplanation: string | null;
  } | null>(null);

  useEffect(() => {
    fetch("/api/threat-intel/feed")
      .then(r => (r.ok ? r.json() : null))
      .then(data => {
        if (data && Array.isArray(data.feed)) setFeed(data.feed);
      })
      .catch(() => {});
  }, []);

  async function analyzeIndicator(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await fetch("/api/threat-intel/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator, language })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Could not analyze indicator.");
      setResult(data);
      onRecordAudit("Threat Intel Lookup", "Intelligence", `Analyzed ${data.analysis.indicatorType}`, "success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not analyze threat indicator.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="screen-stack">
      <form className="app-card form-stack" onSubmit={analyzeIndicator}>
        <div>
          <h1>AI Threat Intelligence Explainer</h1>
          <p className="subtext">Inspect known threat indicators (CVE IDs, suspicious domains, IPs, file hashes, or attack names) and browse emerging cyber threat advisories.</p>
        </div>
        {error && <div className="inline-alert" style={{ marginBottom: 0 }}><div><strong>Notice</strong><p>{error}</p></div></div>}
        <label className="field">
          <span>Enter indicator or emerging threat term</span>
          <input
            required
            value={indicator}
            onChange={e => setIndicator(e.target.value)}
            placeholder="Example: CVE-2024-3094, http://verify-login.xyz, or QR Code Phishing"
          />
        </label>
        <div className="hero-actions" style={{ marginTop: "4px" }}>
          <button type="submit" className="primary-btn full-mobile" disabled={busy}>
            <Radar size={16} />
            <span>{busy ? "Analyzing indicator..." : "Explain Threat Indicator"}</span>
          </button>
          <button type="button" className="secondary-btn full-mobile" onClick={() => setIndicator("CVE-2024-3094")}>
            Try sample CVE
          </button>
        </div>
      </form>

      {result && (
        <section className="app-card form-stack">
          <div className="factor-head">
            <h2>{result.analysis.indicatorType}</h2>
            <span className={`tone-text ${toneOf(result.analysis.severity)}`}>{result.analysis.severity} severity</span>
          </div>
          <div className="tool-result-list">
            {result.analysis.observations.map((obs, i) => (
              <p key={i} className="subtext">• {obs}</p>
            ))}
          </div>
          {result.aiExplanation && (
            <div className="ai-callout">
              <div className="meta-line" style={{ color: "var(--accent)", marginBottom: "6px" }}>
                <Sparkles size={14} />
                <span>Gemini Plain-Language Explainer</span>
              </div>
              <p className="history-answer" style={{ color: "var(--text)" }}>{result.aiExplanation}</p>
            </div>
          )}
          <div className="tool-result-item">
            <strong>Preventive Actions</strong>
            {result.analysis.preventiveActions.map((act, i) => (
              <p key={i} className="subtext">• {act}</p>
            ))}
          </div>
        </section>
      )}

      <section className="app-card form-stack">
        <div>
          <h2>Trusted Emerging Cyber Threats Feed</h2>
          <p className="subtext">Plain-language advisories synthesized from public security standards</p>
        </div>
        <div className="tool-result-list">
          {feed.map(item => (
            <div key={item.id} className="tool-result-item">
              <div className="factor-head">
                <strong>{item.name}</strong>
                <span className={`tone-text ${toneOf(item.severity)}`}>{item.severity}</span>
              </div>
              <p className="meta-line" style={{ margin: "4px 0" }}>
                <span>{item.category}</span>
                <span>·</span>
                <span>{item.source}</span>
              </p>
              <p className="subtext">{item.summary}</p>
              <p className="subtext" style={{ color: "var(--accent)", marginTop: "6px" }}>
                Prevention: {item.preventiveActions[0]}
              </p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 13. AI Cybersecurity Learning Tutor (Lessons + Interactive Quizzes)        */
/* -------------------------------------------------------------------------- */
type QuizQuestion = {
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
};

type QuizDifficulty = "Beginner" | "Intermediate" | "Advanced";

const LEARNING_MODULES: {
  id: string;
  title: string;
  level: string;
  duration: string;
  summary: string;
  keyTakeaways: string[];
  quizzesByDifficulty: Record<QuizDifficulty, QuizQuestion[]>;
}[] = [
  {
    id: "phishing",
    title: "Phishing & Scam Awareness",
    level: "Stage 1 · Essential",
    duration: "5 min",
    summary: "Spot urgent pressure tactics, fake domains, QR quishing, and WhatsApp/SMS impersonation before clicking.",
    keyTakeaways: [
      "Legitimate banks and government agencies never ask for OTPs, PINs, or passwords over SMS, WhatsApp, or phone calls.",
      "Always inspect the root domain right before the first '/' — 'bank-verify.xyz' is NOT your bank.",
      "When pressured with 'Account locked in 24 hours', close the message and open the official app directly."
    ],
    quizzesByDifficulty: {
      Beginner: [
        {
          question: "You get a WhatsApp message from 'Bank Support' saying your KYC expires in 2 hours with a link to http://secure-kyc-bank.xyz. What should you do?",
          options: [
            "Click the link quickly so your account is not blocked",
            "Reply asking if they are genuine",
            "Ignore the link and check directly inside your bank's official app",
            "Share your OTP to confirm your identity"
          ],
          correctIndex: 2,
          explanation: "Urgency combined with an unencrypted .xyz lookalike domain is a classic phishing attack — always verify inside the official app."
        },
        {
          question: "Which clue most strongly signals sender impersonation in an email?",
          options: [
            "The email has a company logo at the top",
            "A 'bank security' alert sent from bank.alerts@gmail.com",
            "The email uses polite grammar",
            "The email arrives during business hours"
          ],
          correctIndex: 1,
          explanation: "Official organizations send security notices from their own verified domain, not free consumer Gmail/Yahoo addresses."
        }
      ],
      Intermediate: [
        {
          question: "A link reads https://login.mybank.com.verify-account.xyz/session. Who actually owns this website?",
          options: [
            "mybank.com",
            "login.mybank.com",
            "verify-account.xyz",
            "The browser certificate authority"
          ],
          correctIndex: 2,
          explanation: "The real domain owner is always the registrable domain right before the first single '/' — here 'verify-account.xyz'."
        },
        {
          question: "Why does a browser HTTPS padlock NOT guarantee a link is safe from phishing?",
          options: [
            "HTTPS only works on mobile browsers",
            "Attackers easily obtain free TLS certificates for fake lookalike domains",
            "HTTPS disables password autofill",
            "Padlocks only indicate website loading speed"
          ],
          correctIndex: 1,
          explanation: "HTTPS encrypts traffic in transit, but phishing sites frequently use free HTTPS certificates on spoofed domains."
        }
      ],
      Advanced: [
        {
          question: "Which attack captures both your password AND live session cookie even when SMS/TOTP MFA is enabled?",
          options: [
            "Adversary-in-the-Middle (AiTM) reverse-proxy phishing",
            "Plain brute-force guessing without network access",
            "Standard cookie banner tracking",
            "Local CSS styling injection"
          ],
          correctIndex: 0,
          explanation: "AiTM phishing proxies sit between you and the real login server to replay credentials and steal session tokens — FIDO2 Passkeys stop this."
        },
        {
          question: "How does a domain beginning with 'xn--' pose a phishing risk?",
          options: [
            "It forces HTTP downgrade automatically",
            "It represents Punycode encoding, which can mask internationalized homograph lookalike domains",
            "It indicates a verified banking subdomain",
            "It blocks all JavaScript execution"
          ],
          correctIndex: 1,
          explanation: "Punycode ('xn--') encodes non-ASCII Unicode characters that can visually mimic letters in well-known brands."
        }
      ]
    }
  },
  {
    id: "passwords",
    title: "Password & MFA Mastery",
    level: "Stage 2 · Core",
    duration: "6 min",
    summary: "Understand why password reuse is the #1 breach multiplier and how passkeys + authenticator apps stop takeovers.",
    keyTakeaways: [
      "Length beats complexity alone: a unique 16+ character passphrase takes centuries to crack.",
      "Never reuse your email password on shopping, forum, or gaming websites.",
      "Passkeys and Authenticator apps resist SIM-swapping far better than SMS codes."
    ],
    quizzesByDifficulty: {
      Beginner: [
        {
          question: "Why is reusing the same strong password on 10 different websites still dangerous?",
          options: [
            "Websites automatically expire reused passwords",
            "If just one small site is breached, attackers automatically test that email+password on banking and email sites",
            "Browsers refuse to save reused passwords",
            "It slows down your login speed"
          ],
          correctIndex: 1,
          explanation: "Credential stuffing bots test leaked password pairs across thousands of major email, banking, and social sites within minutes."
        },
        {
          question: "Which Multi-Factor Authentication method gives the strongest phishing resistance?",
          options: [
            "Security questions like mother's maiden name",
            "SMS text message code",
            "Passkey (FIDO2 / device biometrics) or Authenticator app",
            "Emailing a backup code to yourself"
          ],
          correctIndex: 2,
          explanation: "Passkeys are cryptographically bound to the real website domain, making fake phishing sites unable to steal them."
        }
      ],
      Intermediate: [
        {
          question: "You receive 6 unexpected MFA push notifications at 2 AM while you are not signing in. What attack is occurring?",
          options: [
            "Routine cloud sync",
            "MFA fatigue (prompt bombing) — attackers already have your password",
            "Browser cache corruption",
            "Normal password expiration"
          ],
          correctIndex: 1,
          explanation: "Prompt bombing means someone already has your password and is hoping you tap 'Approve' out of annoyance. Deny it and change your password immediately."
        },
        {
          question: "What is the safest place to store recovery backup codes for MFA?",
          options: [
            "In a public cloud note with link sharing on",
            "In an offline encrypted vault or printed sheet locked safely at home",
            "In your email signature",
            "In a screenshot shared on messaging apps"
          ],
          correctIndex: 1,
          explanation: "Offline storage prevents an attacker who compromises your email or cloud drive from also seizing your MFA recovery codes."
        }
      ],
      Advanced: [
        {
          question: "Why does FIDO2/WebAuthn resist phishing even if a user accidentally visits a lookalike domain?",
          options: [
            "The browser checks the password length locally",
            "The authenticator signs a cryptographic challenge bound to the exact Relying Party origin domain",
            "It sends a second SMS confirmation",
            "It encrypts the URL bar"
          ],
          correctIndex: 1,
          explanation: "Because WebAuthn binds credentials to the cryptographic origin, the authenticator refuses to produce a valid assertion on spoofed domains."
        },
        {
          question: "What makes PBKDF2 / Argon2id superior to plain SHA-256 for deriving encryption keys from user passphrases?",
          options: [
            "They produce shorter hashes",
            "They are intentionally computationally expensive with unique random salts to resist offline GPU cracking",
            "They skip salt generation",
            "They store plaintext hints"
          ],
          correctIndex: 1,
          explanation: "Memory-hard and high-iteration KDFs with per-record random salts slow brute-force attacks by orders of magnitude."
        }
      ]
    }
  },
  {
    id: "mobile",
    title: "Mobile Privacy & App Permissions",
    level: "Stage 3 · Intermediate",
    duration: "5 min",
    summary: "Limit background location tracking, third-party ad brokers, and unnecessary microphone/contacts permissions.",
    keyTakeaways: [
      "Set location permission to 'While Using App' or 'Approximate' unless turn-by-turn navigation is needed.",
      "Audit connected Google/Apple OAuth third-party apps every few months and remove apps you no longer use.",
      "Turn off personalized ad tracking and limit public profile search indexing."
    ],
    quizzesByDifficulty: {
      Beginner: [
        {
          question: "A basic flashlight or wallpaper app requests access to your Contacts and precise background Location. What is the safest response?",
          options: [
            "Grant both permissions so the app runs smoothly",
            "Deny unnecessary permissions or uninstall the app",
            "Share location only at night",
            "Create a second email address"
          ],
          correctIndex: 1,
          explanation: "Apps requesting permissions unrelated to their core purpose often harvest personal data for ad brokers or profiling."
        },
        {
          question: "What does setting Location access to 'While Using the App' protect against?",
          options: [
            "Battery charging speed",
            "Continuous silent background movement tracking when the app is closed",
            "Receiving phone calls",
            "Wi-Fi router updates"
          ],
          correctIndex: 1,
          explanation: "Restricting location to active foreground use stops apps from logging your daily routine in the background."
        }
      ],
      Intermediate: [
        {
          question: "Why should you periodically revoke unused third-party OAuth ('Sign in with Google/Apple') connections?",
          options: [
            "They slow down Wi-Fi speeds",
            "If an old third-party app is breached or sold, active OAuth tokens may still allow reading granted account scopes",
            "They delete your local photos",
            "They disable passkeys"
          ],
          correctIndex: 1,
          explanation: "Pruning stale OAuth permissions enforces least-privilege access and minimizes blast radius if a third party is compromised."
        },
        {
          question: "What privacy benefit does enabling DNS-over-HTTPS (DoH) provide on public Wi-Fi?",
          options: [
            "It hides your screen from nearby people",
            "It encrypts domain name lookups so local hotspot operators cannot easily log or spoof DNS queries",
            "It replaces the need for HTTPS",
            "It automatically changes passwords"
          ],
          correctIndex: 1,
          explanation: "DoH encrypts DNS queries inside HTTPS tunnels, protecting against passive local Wi-Fi eavesdropping and DNS tampering."
        }
      ],
      Advanced: [
        {
          question: "Under India's DPDP Act and EU GDPR, what makes a consent prompt compliant?",
          options: [
            "Pre-checked boxes bundled with unrelated marketing terms",
            "Free, specific, informed, unambiguous opt-in with equally easy withdrawal",
            "Hiding opt-out inside a 50-page PDF",
            "Collecting contacts automatically on install"
          ],
          correctIndex: 1,
          explanation: "Modern data protection frameworks forbid dark patterns and require affirmative, granular, easily revocable consent."
        },
        {
          question: "Why can granting a browser extension 'Read and change all your data on all websites' be high-risk?",
          options: [
            "It only affects bookmarks",
            "A malicious update or compromised extension can inspect page DOM, form inputs, and session cookies across every site you visit",
            "It disables dark mode",
            "It prevents PDF downloads"
          ],
          correctIndex: 1,
          explanation: "Broad host permissions grant extensions full access to web pages; restrict extensions to click-to-run or specific sites."
        }
      ]
    }
  },
  {
    id: "incident",
    title: "Incident Containment & Recovery",
    level: "Stage 4 · Resilience",
    duration: "5 min",
    summary: "Know the exact first-15-minutes checklist if an account is compromised, a scam link is clicked, or a device is lost.",
    keyTakeaways: [
      "Always lock down your primary email account first and inspect hidden forwarding rules.",
      "Revoke all active device sessions and untrusted OAuth tokens right after changing your password.",
      "Report financial/UPI fraud immediately to your bank and the national cybercrime helpline (e.g., 1930 in India)."
    ],
    quizzesByDifficulty: {
      Beginner: [
        {
          question: "If you suspect someone broke into your email and bank accounts, which account should you secure FIRST?",
          options: [
            "Your gaming account",
            "Your primary email account (used for password resets everywhere else)",
            "A news subscription",
            "Your wallpaper theme"
          ],
          correctIndex: 1,
          explanation: "Your primary email receives password reset links for all other accounts — locking it down stops attackers from regaining access."
        },
        {
          question: "After changing a compromised account's password, what critical step do many people forget?",
          options: [
            "Changing the desktop wallpaper",
            "Signing out / revoking all active sessions and unknown connected devices",
            "Clearing browser bookmarks",
            "Turning off notifications"
          ],
          correctIndex: 1,
          explanation: "Existing stolen session cookies can sometimes remain valid until you explicitly sign out all active devices."
        }
      ],
      Intermediate: [
        {
          question: "After recovering a hacked email account, why must you inspect 'Forwarding & Filters' settings?",
          options: [
            "To free up disk space",
            "Attackers often plant silent auto-forwarding rules to keep receiving your OTPs and password reset emails",
            "To speed up inbox search",
            "To enable dark theme"
          ],
          correctIndex: 1,
          explanation: "Persistence rules let attackers continue intercepting sensitive mail even after you reset your password."
        },
        {
          question: "What should you do immediately if you accidentally entered credentials on a phishing website?",
          options: [
            "Wait a week to see if anything happens",
            "Change the password on the real site immediately, update any other sites reusing it, and enable MFA",
            "Only delete the browser tab",
            "Reply to the phishing email asking them to delete it"
          ],
          correctIndex: 1,
          explanation: "Automated bots test phished credentials within seconds — rotating the password and enabling MFA rapidly cuts off misuse."
        }
      ],
      Advanced: [
        {
          question: "During a suspected SIM-swap attack where your phone suddenly loses cellular signal ('No Service'), what should you do?",
          options: [
            "Restart your phone repeatedly for several hours",
            "Contact your mobile carrier from another phone immediately to freeze the SIM and check financial/email accounts",
            "Turn off Wi-Fi",
            "Wait until the next billing cycle"
          ],
          correctIndex: 1,
          explanation: "Sudden loss of signal alongside login alerts is a hallmark of SIM swapping — fast carrier intervention limits SMS OTP hijacking."
        },
        {
          question: "Why is preserving phishing headers, URLs, and transaction IDs important during incident recovery?",
          options: [
            "It increases Wi-Fi throughput",
            "Banks and cybercrime investigators require intact evidence and timestamps to trace fraud and block attacker infrastructure",
            "It automatically restores lost passwords",
            "It disables cookies"
          ],
          correctIndex: 1,
          explanation: "Screenshots, sender headers, and transaction reference numbers accelerate bank chargebacks and law-enforcement takedowns."
        }
      ]
    }
  }
];

export function CyberLearningTutorTool({
  riskLevel,
  language,
  quizHistory = [],
  simulationStats = { completed: 0, avgAccuracy: 0 },
  completedAuditCount = 0,
  onOpenPhishingLab,
  onRecordAudit,
  onQuizCompleted,
  onToast
}: {
  riskLevel: string;
  language: SupportedLanguage;
  quizHistory?: { topic: string; score: number; total: number; createdAt: string }[];
  simulationStats?: { completed: number; avgAccuracy: number };
  completedAuditCount?: number;
  onOpenPhishingLab?: () => void;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
  onQuizCompleted?: (result: { topic: string; score: number; total: number }) => void;
  onToast: (msg: string) => void;
}) {
  const [selectedId, setSelectedId] = useState(LEARNING_MODULES[0].id);
  const [difficulty, setDifficulty] = useState<QuizDifficulty>("Beginner");
  const [customQuiz, setCustomQuiz] = useState<QuizQuestion[] | null>(null);
  const [answers, setAnswers] = useState<Record<number, number>>({});
  const [completedModules, setCompletedModules] = useState<string[]>([]);
  const [reportedQuizKey, setReportedQuizKey] = useState<string | null>(null);
  const [quizBusy, setQuizBusy] = useState(false);
  const [quizError, setQuizError] = useState<string | null>(null);

  const activeMod = LEARNING_MODULES.find(m => m.id === selectedId) || LEARNING_MODULES[0];
  const questions = customQuiz || activeMod.quizzesByDifficulty[difficulty];

  const correctCount = questions.filter((q, idx) => answers[idx] === q.correctIndex).length;
  const answeredCount = Object.keys(answers).length;

  async function generateAiQuiz() {
    setQuizBusy(true);
    setQuizError(null);
    try {
      const r = await fetch("/api/tutor/quiz", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ topic: activeMod.title, difficulty, language })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Could not generate custom AI quiz.");
      if (Array.isArray(data.questions) && data.questions.length > 0) {
        setCustomQuiz(data.questions);
        setAnswers({});
        onRecordAudit(
          "AI Tutor Quiz Generated",
          "Learning",
          `Generated ${difficulty} ${activeMod.title} quiz (${language})`,
          "success"
        );
        onToast(`New ${difficulty} Gemini quiz generated`);
      }
    } catch (err) {
      setQuizError(err instanceof Error ? err.message : "Could not generate AI quiz.");
    } finally {
      setQuizBusy(false);
    }
  }

  // Build Personalized Cybersecurity Learning Path based on risk, quiz history, drills, and audit progress
  const hasPassedTopic = (keyword: string) =>
    completedModules.some(m => m.includes(keyword)) ||
    quizHistory.some(q => q.topic.toLowerCase().includes(keyword) && q.score / Math.max(1, q.total) >= 0.7);

  const learningStages = [
    {
      id: "phishing",
      stage: "Step 1",
      title: "Phishing & Scam Defense",
      reason:
        riskLevel === "Critical" || riskLevel === "High"
          ? "Priority #1 for your current risk posture"
          : "Essential daily defense against SMS/WhatsApp/email scams",
      done: hasPassedTopic("phish"),
      duration: "5 min",
      actionLabel: "Study & Quiz",
      onAction: () => {
        setSelectedId("phishing");
        setCustomQuiz(null);
        setAnswers({});
      }
    },
    {
      id: "passwords",
      stage: "Step 2",
      title: "Password Hygiene & Passkeys",
      reason: "Stops credential stuffing and SIM-swap account takeovers",
      done: hasPassedTopic("password"),
      duration: "6 min",
      actionLabel: "Study & Quiz",
      onAction: () => {
        setSelectedId("passwords");
        setCustomQuiz(null);
        setAnswers({});
      }
    },
    {
      id: "sim_drill",
      stage: "Step 3",
      title: "Hands-On Phishing Simulation Drill",
      reason:
        simulationStats.completed > 0
          ? `Current accuracy: ${simulationStats.avgAccuracy}% across ${simulationStats.completed} drill(s)`
          : "Practice spotting warning signs on safe fictional scams",
      done: simulationStats.completed > 0 && simulationStats.avgAccuracy >= 75,
      duration: "4 min",
      actionLabel: "Open Lab",
      onAction: () => {
        if (onOpenPhishingLab) {
          onOpenPhishingLab();
        } else {
          setSelectedId("phishing");
        }
      }
    },
    {
      id: "mobile",
      stage: "Step 4",
      title: "Mobile Privacy, DPDP & Incident Readiness",
      reason:
        completedAuditCount < 3
          ? `Complete Privacy Audit steps (${completedAuditCount} done) & lock down permissions`
          : "Advance to intermediate & advanced recovery scenarios",
      done: hasPassedTopic("mobile") && hasPassedTopic("incident"),
      duration: "8 min",
      actionLabel: "Study & Quiz",
      onAction: () => {
        setSelectedId("mobile");
        setCustomQuiz(null);
        setAnswers({});
      }
    }
  ];

  const completedStagesCount = learningStages.filter(s => s.done).length;
  const pathProgressPct = Math.round((completedStagesCount / learningStages.length) * 100);

  return (
    <div className="screen-stack">
      {/* Module 12: Personalized Cybersecurity Learning Path */}
      <section className="app-card form-stack">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h1>Personalized Cybersecurity Learning Path</h1>
            <p className="subtext">
              Adaptive training roadmap shaped by your security score ({riskLevel} risk), quiz history, and Phishing Lab drills
            </p>
          </div>
          <span className="tabular tone-text low">
            <Award size={15} style={{ marginRight: "4px", verticalAlign: "-2px" }} />
            {completedStagesCount}/{learningStages.length} mastered
          </span>
        </div>

        <div className="progress-track" role="progressbar" aria-valuenow={pathProgressPct} aria-valuemin={0} aria-valuemax={100}>
          <div className="progress-fill" style={{ width: `${pathProgressPct}%` }} />
        </div>

        <div className="learning-path-grid">
          {learningStages.map(st => (
            <div key={st.id} className={st.done ? "learning-stage-card done" : "learning-stage-card"}>
              <div className="factor-head">
                <span className="subtext" style={{ fontWeight: 700 }}>{st.stage} · {st.duration}</span>
                <span className={st.done ? "tone-text low" : "tone-text moderate"}>
                  {st.done ? "✓ Completed" : "Next up"}
                </span>
              </div>
              <strong>{st.title}</strong>
              <p className="subtext">{st.reason}</p>
              <button
                type="button"
                className="secondary-btn compact-btn"
                style={{ alignSelf: "flex-start", marginTop: "auto" }}
                onClick={st.onAction}
              >
                <Compass size={14} />
                <span>{st.actionLabel}</span>
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Topic Lesson Card */}
      <section className="app-card form-stack">
        <div>
          <h2>Cybersecurity Quiz & Interactive Tutor</h2>
          <p className="subtext">Pick a security track and difficulty level, then test yourself with instant explanations.</p>
        </div>

        <div className="two-col-fields">
          <div className="field">
            <span>Training topic</span>
            <div className="segmented-bar" role="tablist" aria-label="Learning modules">
              {LEARNING_MODULES.map(m => (
                <button
                  key={m.id}
                  type="button"
                  role="tab"
                  aria-selected={selectedId === m.id}
                  className={selectedId === m.id ? "seg-btn active" : "seg-btn"}
                  onClick={() => {
                    setSelectedId(m.id);
                    setCustomQuiz(null);
                    setAnswers({});
                    setQuizError(null);
                  }}
                >
                  {completedModules.includes(m.id) ? "✓ " : ""}{m.title.split(" ")[0]}
                </button>
              ))}
            </div>
          </div>

          <div className="field">
            <span>Quiz difficulty level</span>
            <div className="segmented-bar" role="tablist" aria-label="Quiz difficulty">
              {(["Beginner", "Intermediate", "Advanced"] as const).map(lvl => (
                <button
                  key={lvl}
                  type="button"
                  role="tab"
                  aria-selected={difficulty === lvl}
                  className={difficulty === lvl ? "seg-btn active" : "seg-btn"}
                  onClick={() => {
                    setDifficulty(lvl);
                    setCustomQuiz(null);
                    setAnswers({});
                    setQuizError(null);
                  }}
                >
                  {lvl}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="tool-result-item">
          <div className="factor-head">
            <strong>{activeMod.title}</strong>
            <span className="tone-text low">{activeMod.level} · {activeMod.duration}</span>
          </div>
          <p className="subtext" style={{ marginTop: "4px" }}>{activeMod.summary}</p>
          <div style={{ marginTop: "10px" }}>
            {activeMod.keyTakeaways.map((tip, i) => (
              <p key={i} className="subtext">• {tip}</p>
            ))}
          </div>
        </div>
      </section>

      <section className="app-card form-stack">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h2>{difficulty} Quiz ({correctCount}/{questions.length} correct)</h2>
            <p className="subtext">Tap an answer to check your understanding immediately — works offline too</p>
          </div>
          <button type="button" className="secondary-btn compact-btn" onClick={generateAiQuiz} disabled={quizBusy}>
            <RefreshCw size={14} />
            <span>{quizBusy ? "Generating..." : `New AI ${difficulty} Quiz`}</span>
          </button>
        </div>

        {quizError && <p className="subtext tone-text high">{quizError}</p>}

        <div className="tool-result-list">
          {questions.map((q, qIdx) => {
            const chosen = answers[qIdx];
            return (
              <div key={qIdx} className="tool-result-item form-stack" style={{ gap: "8px" }}>
                <strong>Q{qIdx + 1}. {q.question}</strong>
                <div className="quiz-options">
                  {q.options.map((opt, oIdx) => {
                    const isPicked = chosen === oIdx;
                    const isCorrect = oIdx === q.correctIndex;
                    const cls =
                      chosen === undefined
                        ? "quiz-opt"
                        : isCorrect
                          ? "quiz-opt correct"
                          : isPicked
                            ? "quiz-opt wrong"
                            : "quiz-opt";
                    return (
                      <button
                        key={oIdx}
                        type="button"
                        className={cls}
                        onClick={() => {
                          const nextAnswers = { ...answers, [qIdx]: oIdx };
                          setAnswers(nextAnswers);
                          if (oIdx === q.correctIndex && !completedModules.includes(activeMod.id)) {
                            setCompletedModules(prev => [...prev, activeMod.id]);
                          }
                          if (Object.keys(nextAnswers).length === questions.length) {
                            const finalScore = questions.filter((qq, i) => nextAnswers[i] === qq.correctIndex).length;
                            const key = `${activeMod.id}:${difficulty}:${questions.length}:${finalScore}`;
                            if (reportedQuizKey !== key) {
                              setReportedQuizKey(key);
                              onQuizCompleted?.({
                                topic: `${activeMod.title} (${difficulty})`,
                                score: finalScore,
                                total: questions.length
                              });
                            }
                          }
                        }}
                      >
                        {opt}
                      </button>
                    );
                  })}
                </div>
                {chosen !== undefined && (
                  <p className={chosen === q.correctIndex ? "subtext tone-text low" : "subtext tone-text high"}>
                    {chosen === q.correctIndex ? "Correct! " : "Not quite — "}{q.explanation}
                  </p>
                )}
              </div>
            );
          })}
        </div>

        {answeredCount === questions.length && questions.length > 0 && (
          <div className="ai-callout">
            <strong className="tone-text low">
              <GraduationCap size={15} style={{ marginRight: "6px", verticalAlign: "-2px" }} />
              {difficulty} Quiz Complete — Score: {Math.round((correctCount / questions.length) * 100)}%
            </strong>
          </div>
        )}
      </section>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 14. AI Suspicious Activity Explainer                                       */
/* -------------------------------------------------------------------------- */
export function SuspiciousActivityExplainerTool({
  auditLogs,
  sessions,
  language,
  onRecordAudit,
  onToast
}: {
  auditLogs: CloudAuditLog[];
  sessions: CloudSession[];
  language: SupportedLanguage;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
  onToast: (msg: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<{
    report: {
      riskScore: number;
      verdict: string;
      eventsAnalyzed: number;
      findings: { id: string; severity: string; eventTitle: string; whySuspicious: string; recommendedAction: string }[];
    };
    aiSummary: string | null;
  } | null>(null);

  async function runExplainer(useSample = false) {
    setBusy(true);
    setError(null);
    const sampleLogs = [
      { action: "Step-Up Re-Authentication", category: "Zero-Trust", detail: "Failed re-auth attempt", device: "Unknown Linux · Firefox", status: "warning", createdAt: "2026-12-06T02:15:00.000Z" },
      { action: "Secure Vault Deletion", category: "Vault", detail: "Deleted banking app entry", device: "Unknown Windows · Edge", status: "warning", createdAt: "2026-12-06T02:18:00.000Z" },
      { action: "Secure Vault Deletion", category: "Vault", detail: "Deleted email recovery note", device: "Unknown Windows · Edge", status: "blocked", createdAt: "2026-12-06T02:19:00.000Z" }
    ];
    const sampleSessions = [
      { id: "s1", device: "iOS Device", browser: "Safari", status: "active", mfaVerified: true, createdAt: new Date().toISOString() },
      { id: "s2", device: "Unknown Windows Workstation", browser: "Edge", status: "active", mfaVerified: false, createdAt: new Date().toISOString() },
      { id: "s3", device: "Linux Workstation", browser: "Firefox", status: "revoked", mfaVerified: false, createdAt: new Date().toISOString() }
    ];
    try {
      const r = await fetch("/api/activity/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          auditLogs: useSample ? sampleLogs : auditLogs.slice(0, 40),
          sessions: useSample ? sampleSessions : sessions.slice(0, 20),
          language
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Could not analyze activity logs.");
      setAnalysis(data);
      onRecordAudit("Suspicious Activity Analysis", "Audit", `Verdict: ${data.report.verdict} (${data.report.riskScore}/100)`, "success");
      onToast(useSample ? "Sample suspicious events analyzed" : "Your activity logs analyzed");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not explain activity.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="screen-stack">
      <section className="app-card form-stack">
        <div>
          <h1>AI Suspicious Activity Explainer</h1>
          <p className="subtext">Analyze your login sessions and security audit events to detect unusual patterns and understand why an event may be risky.</p>
        </div>
        {error && <div className="inline-alert" style={{ marginBottom: 0 }}><div><strong>Notice</strong><p>{error}</p></div></div>}
        <div className="hero-actions" style={{ marginTop: "4px" }}>
          <button type="button" className="primary-btn full-mobile" onClick={() => runExplainer(false)} disabled={busy}>
            <Activity size={16} />
            <span>{busy ? "Analyzing events..." : `Analyze My Activity (${auditLogs.length + sessions.length})`}</span>
          </button>
          <button type="button" className="secondary-btn full-mobile" onClick={() => runExplainer(true)} disabled={busy}>
            <AlertTriangle size={16} />
            <span>Test Suspicious Scenario</span>
          </button>
        </div>
      </section>

      {analysis && (
        <section className="app-card form-stack">
          <div className="factor-head">
            <h2>Verdict: <span className={`tone-text ${toneOf(analysis.report.verdict)}`}>{analysis.report.verdict}</span></h2>
            <strong className="tabular">{analysis.report.riskScore}/100 risk</strong>
          </div>
          {analysis.aiSummary && (
            <div className="ai-callout">
              <div className="meta-line" style={{ color: "var(--accent)", marginBottom: "6px" }}>
                <Sparkles size={14} />
                <span>AI Activity Explanation</span>
              </div>
              <p className="history-answer" style={{ color: "var(--text)" }}>{analysis.aiSummary}</p>
            </div>
          )}
          <div className="tool-result-list">
            {analysis.report.findings.map(f => (
              <div key={f.id} className="tool-result-item">
                <div className="factor-head">
                  <strong>{f.eventTitle}</strong>
                  <span className={`tone-text ${toneOf(f.severity)}`}>{f.severity}</span>
                </div>
                <p className="subtext">{f.whySuspicious}</p>
                <p className="subtext" style={{ color: "var(--accent)", marginTop: "5px" }}>
                  <ShieldCheck size={13} style={{ marginRight: "4px", verticalAlign: "-2px" }} />
                  {f.recommendedAction}
                </p>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Feature A & B: Reusable AI Risk Scoring Scale + Explainable AI (XAI) Panel */
/* -------------------------------------------------------------------------- */
export type XaiBreakdown = {
  detectedIndicators: string[];
  whyDangerous: string;
  nextSteps: string[];
};

export function ExplainableAiPanel({
  riskScore,
  riskBand,
  disclaimer,
  xai
}: {
  riskScore: number;
  riskBand: string;
  disclaimer?: string;
  xai: XaiBreakdown;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(riskScore)));
  const activeTier =
    clamped >= 81 ? "critical" : clamped >= 61 ? "high" : clamped >= 31 ? "moderate" : "low";

  return (
    <section className="app-card form-stack" aria-label="Explainable AI Risk Breakdown">
      <div className="factor-head">
        <div>
          <h2>Explainable AI (XAI) Risk Analysis</h2>
          <p className="subtext">
            {disclaimer ||
              "Illustrative risk score (0–100) computed from explainable indicators — not a live device or network scan."}
          </p>
        </div>
        <strong className={`tabular tone-text ${activeTier}`}>
          {clamped}/100 · {riskBand}
        </strong>
      </div>

      {/* Calibrated 0-100 Illustrative Scale */}
      <div className="risk-scale-grid" role="list" aria-label="Risk score tiers">
        {[
          { id: "low", range: "0–30", label: "Low risk" },
          { id: "moderate", range: "31–60", label: "Medium risk" },
          { id: "high", range: "61–80", label: "High risk" },
          { id: "critical", range: "81–100", label: "Critical risk" }
        ].map(tier => (
          <div
            key={tier.id}
            role="listitem"
            className={activeTier === tier.id ? `risk-scale-cell active ${tier.id}` : "risk-scale-cell"}
          >
            <strong className="tabular">{tier.range}</strong>
            <span>{tier.label}</span>
          </div>
        ))}
      </div>

      {/* 3-Part Explainable AI (XAI) Breakdown */}
      <div className="xai-grid">
        <div className="xai-block">
          <strong>1. What suspicious indicators were detected?</strong>
          <ul className="xai-list">
            {xai.detectedIndicators.map((ind, i) => (
              <li key={i}>{ind}</li>
            ))}
          </ul>
        </div>

        <div className="xai-block">
          <strong>2. Why is this potentially dangerous?</strong>
          <p className="subtext" style={{ color: "var(--text)", marginTop: "6px" }}>
            {xai.whyDangerous}
          </p>
        </div>

        <div className="xai-block">
          <strong>3. What should you do next?</strong>
          <ol className="xai-list ordered">
            {xai.nextSteps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Feature E: AI Phishing Simulation Lab (Safe Fictional Training Drills)     */
/* -------------------------------------------------------------------------- */
type SimScenario = {
  id: string;
  channel: "Email" | "SMS" | "WhatsApp";
  difficulty: "Beginner" | "Intermediate" | "Advanced";
  title: string;
  sender: string;
  subject: string;
  message: string;
  riskScore: number;
  riskBand: string;
  disclaimer: string;
  redFlags: { id: string; label: string; isRedFlag: boolean; explanation: string }[];
  xai: XaiBreakdown;
};

export function PhishingSimulationLabTool({
  language,
  onRecordAudit,
  onSimulationCompleted,
  onToast
}: {
  language: SupportedLanguage;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
  onSimulationCompleted?: (accuracy: number) => void;
  onToast: (msg: string) => void;
}) {
  const [channel, setChannel] = useState<"SMS" | "Email" | "WhatsApp">("SMS");
  const [difficulty, setDifficulty] = useState<"Beginner" | "Intermediate" | "Advanced">("Beginner");
  const [scenario, setScenario] = useState<SimScenario | null>(null);
  const [selectedFlags, setSelectedFlags] = useState<string[]>([]);
  const [submitted, setSubmitted] = useState(false);
  const [loading, setLoading] = useState(false);
  const [labError, setLabError] = useState<string | null>(null);

  async function loadScenario(
    nextChannel: "SMS" | "Email" | "WhatsApp",
    nextDiff: "Beginner" | "Intermediate" | "Advanced",
    generateWithAi: boolean
  ) {
    setLoading(true);
    setLabError(null);
    setSubmitted(false);
    setSelectedFlags([]);
    try {
      const r = await fetch("/api/phishing/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel: nextChannel,
          difficulty: nextDiff,
          language,
          generateWithAi
        })
      });
      const data = await r.json();
      if (!r.ok || !data.activeScenario) {
        throw new Error(data.error || "Could not load phishing simulation drill.");
      }
      setScenario(data.activeScenario);
      if (generateWithAi) {
        onRecordAudit(
          "AI Phishing Simulation Generated",
          "Training",
          `Generated fictional ${nextDiff} ${nextChannel} drill (${language})`,
          "success"
        );
        onToast("New fictional AI phishing drill ready");
      }
    } catch (err) {
      setLabError(err instanceof Error ? err.message : "Could not load simulation drill.");
    } finally {
      setLoading(false);
    }
  }

  // Load initial safe drill on mount
  useEffect(() => {
    void loadScenario("SMS", "Beginner", false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function toggleFlag(id: string) {
    if (submitted) return;
    setSelectedFlags(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]));
  }

  function gradeSimulation() {
    if (!scenario || submitted) return;
    const totalFlags = scenario.redFlags.length || 1;
    const correctDecisions = scenario.redFlags.filter(flag => {
      const picked = selectedFlags.includes(flag.id);
      return picked === flag.isRedFlag;
    }).length;
    const accuracy = Math.round((correctDecisions / totalFlags) * 100);
    setSubmitted(true);
    onSimulationCompleted?.(accuracy);
    onRecordAudit(
      "Phishing Simulation Completed",
      "Training",
      `${scenario.title}: ${accuracy}% red-flag detection accuracy`,
      accuracy >= 75 ? "success" : "warning"
    );
    onToast(`Drill scored: ${accuracy}% accuracy`);
  }

  const accuracyPct =
    scenario && submitted
      ? Math.round(
          (scenario.redFlags.filter(f => selectedFlags.includes(f.id) === f.isRedFlag).length /
            Math.max(1, scenario.redFlags.length)) *
            100
        )
      : null;

  return (
    <div className="screen-stack">
      <section className="app-card form-stack">
        <div>
          <h1>AI Phishing Simulation Lab</h1>
          <p className="subtext">
            Practice spotting real-world scam warning signs on 100% fictional examples. Uses reserved .invalid domains — never collects real credentials.
          </p>
        </div>

        <div className="two-col-fields">
          <div className="field">
            <span>Simulation channel</span>
            <div className="segmented-bar" role="tablist" aria-label="Simulation channel">
              {(["SMS", "Email", "WhatsApp"] as const).map(ch => (
                <button
                  key={ch}
                  type="button"
                  role="tab"
                  aria-selected={channel === ch}
                  className={channel === ch ? "seg-btn active" : "seg-btn"}
                  onClick={() => {
                    setChannel(ch);
                    void loadScenario(ch, difficulty, false);
                  }}
                >
                  {ch}
                </button>
              ))}
            </div>
          </div>

          <div className="field">
            <span>Difficulty level</span>
            <div className="segmented-bar" role="tablist" aria-label="Simulation difficulty">
              {(["Beginner", "Intermediate", "Advanced"] as const).map(lvl => (
                <button
                  key={lvl}
                  type="button"
                  role="tab"
                  aria-selected={difficulty === lvl}
                  className={difficulty === lvl ? "seg-btn active" : "seg-btn"}
                  onClick={() => setDifficulty(lvl)}
                >
                  {lvl}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="tool-actions-row">
          <button
            type="button"
            className="primary-btn"
            disabled={loading}
            onClick={() => void loadScenario(channel, difficulty, true)}
          >
            <Sparkles size={16} />
            <span>{loading ? "Generating fictional drill..." : `Generate AI ${channel} Drill (${language})`}</span>
          </button>
          <button
            type="button"
            className="secondary-btn compact-btn"
            disabled={loading}
            onClick={() => void loadScenario(channel, difficulty, false)}
          >
            <RefreshCw size={14} />
            <span>Load Built-In Drill</span>
          </button>
        </div>

        {labError && <p className="subtext tone-text high">{labError}</p>}
      </section>

      {scenario && (
        <>
          <section className="app-card form-stack">
            <div className="factor-head">
              <div>
                <h2>{scenario.title}</h2>
                <p className="subtext">
                  {scenario.channel} · {scenario.difficulty} · {scenario.disclaimer}
                </p>
              </div>
            </div>

            <div className="sim-message-box">
              <div className="meta-line" style={{ marginBottom: "6px" }}>
                <strong>From:</strong>
                <span>{scenario.sender}</span>
              </div>
              <div className="meta-line" style={{ marginBottom: "10px" }}>
                <strong>Subject:</strong>
                <span>{scenario.subject}</span>
              </div>
              <p className="sim-message-body">{scenario.message}</p>
            </div>

            <div>
              <h3>Select every warning sign present in this fictional message:</h3>
              <p className="subtext" style={{ marginBottom: "10px" }}>
                Watch out — one option may be a distractor that is not a real phishing red flag.
              </p>
              <div className="tap-list">
                {scenario.redFlags.map(flag => {
                  const picked = selectedFlags.includes(flag.id);
                  const isCorrectChoice = submitted && picked === flag.isRedFlag;
                  return (
                    <button
                      key={flag.id}
                      type="button"
                      className={picked ? "tap-row completed" : "tap-row"}
                      onClick={() => toggleFlag(flag.id)}
                    >
                      <span className={picked ? "check-box checked" : "check-box"} aria-hidden="true">
                        {picked && <Check size={14} />}
                      </span>
                      <div style={{ flex: 1, textAlign: "left" }}>
                        <span className="row-text" style={{ textDecoration: "none", display: "block" }}>
                          {flag.label}
                        </span>
                        {submitted && (
                          <span
                            className={`subtext tone-text ${isCorrectChoice ? "low" : "high"}`}
                            style={{ display: "block", marginTop: "4px" }}
                          >
                            {flag.isRedFlag ? "True Red Flag" : "Distractor (Not a primary red flag)"} · {flag.explanation}
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {!submitted ? (
              <button
                type="button"
                className="primary-btn full-mobile"
                onClick={gradeSimulation}
                disabled={selectedFlags.length === 0}
              >
                <ShieldCheck size={18} />
                <span>Check My Detection ({selectedFlags.length} selected)</span>
              </button>
            ) : (
              <div className="ai-callout">
                <strong className={`tabular tone-text ${(accuracyPct ?? 0) >= 75 ? "low" : "high"}`}>
                  Detection Accuracy: {accuracyPct}% —{" "}
                  {(accuracyPct ?? 0) >= 75
                    ? "Great spotting! Review the full XAI breakdown below."
                    : "Review the highlighted red flags below and try another drill."}
                </strong>
              </div>
            )}
          </section>

          {submitted && (
            <ExplainableAiPanel
              riskScore={scenario.riskScore}
              riskBand={scenario.riskBand}
              disclaimer={scenario.disclaimer}
              xai={scenario.xai}
            />
          )}
        </>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Module 10: RAG-Powered Cybersecurity Knowledge Base                        */
/* -------------------------------------------------------------------------- */
type RagArticleItem = {
  id: string;
  title: string;
  category: string;
  source: string;
  updatedAt: string;
  tags: string[];
  summary: string;
  content: string;
  keyTakeaways: string[];
};

type RagQueryResponse = {
  query: string;
  language: string;
  synthesizedBy: "gemini-rag" | "local-retrieval";
  aiNotice: string | null;
  answer: string;
  sources: {
    id: string;
    title: string;
    category: string;
    source: string;
    relevanceScore: number;
    snippet: string;
    keyTakeaways: string[];
  }[];
};

const RAG_SAMPLE_QUESTIONS = [
  "Why are passkeys safer than SMS OTP codes?",
  "How do I spot a fake bank or UPI KYC link?",
  "What are my rights under India's DPDP Act and GDPR?",
  "What should I do first if my email account is hacked?"
];

export function KnowledgeBaseRagTool({
  language,
  onRecordAudit,
  onToast
}: {
  language: SupportedLanguage;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
  onToast: (msg: string) => void;
}) {
  const [articles, setArticles] = useState<RagArticleItem[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [selectedCategory, setSelectedCategory] = useState<string>("All");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ragResult, setRagResult] = useState<RagQueryResponse | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch("/api/rag/articles")
      .then(r => (r.ok ? r.json() : null))
      .then(data => {
        if (!active || !data) return;
        if (Array.isArray(data.articles)) setArticles(data.articles);
        if (Array.isArray(data.categories)) setCategories(data.categories);
      })
      .catch(() => {
        /* Offline cache or retry handled gracefully */
      });
    return () => {
      active = false;
    };
  }, []);

  async function runRagSearch(questionText?: string) {
    const q = (questionText ?? query).trim();
    if (q.length < 2) {
      setError("Enter at least 2 characters to search the cybersecurity knowledge base.");
      return;
    }
    setQuery(q);
    setBusy(true);
    setError(null);
    try {
      const r = await fetch("/api/rag/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: q,
          category: selectedCategory === "All" ? undefined : selectedCategory,
          language
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Could not search the knowledge base.");
      setRagResult(data as RagQueryResponse);
      onRecordAudit(
        "RAG Knowledge Base Query",
        "Knowledge Base",
        `Searched "${q.slice(0, 60)}" (${data.sources?.length || 0} cited source(s))`,
        "success"
      );
      onToast(
        data.synthesizedBy === "gemini-rag"
          ? "Source-grounded Gemini RAG answer ready"
          : "Matched verified local knowledge base sources"
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reach knowledge base API.");
    } finally {
      setBusy(false);
    }
  }

  const filteredArticles =
    selectedCategory === "All"
      ? articles
      : articles.filter(a => a.category === selectedCategory);

  return (
    <div className="screen-stack">
      <form
        className="app-card form-stack"
        onSubmit={e => {
          e.preventDefault();
          void runRagSearch();
        }}
      >
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h1>RAG Cybersecurity Knowledge Base</h1>
            <p className="subtext">
              Ask security questions and get answers grounded in verified OWASP, NIST, CERT-In, GDPR, and DPDP reference playbooks with inline citations.
            </p>
          </div>
          <span className="meta-line tabular">
            <BookOpen size={15} />
            <span>{articles.length} guides cached</span>
          </span>
        </div>

        <div className="inline-input-row">
          <input
            type="search"
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder={`Ask a verified security question in ${language}...`}
            aria-label="Search cybersecurity knowledge base"
          />
          <button type="submit" className="primary-btn compact-btn" disabled={busy}>
            <Search size={16} />
            <span>{busy ? "Retrieving..." : "Ask RAG"}</span>
          </button>
        </div>

        <div className="prompt-chips">
          {RAG_SAMPLE_QUESTIONS.map(sample => (
            <button
              key={sample}
              type="button"
              className="chip-btn"
              onClick={() => void runRagSearch(sample)}
              disabled={busy}
            >
              {sample}
            </button>
          ))}
        </div>

        {error && <p className="subtext tone-text high">{error}</p>}
      </form>

      {ragResult && (
        <section className="app-card form-stack">
          <div className="card-header" style={{ marginBottom: 0 }}>
            <div>
              <h2>Source-Grounded Answer</h2>
              <p className="subtext">
                {ragResult.synthesizedBy === "gemini-rag"
                  ? `Synthesized by Gemini RAG (${ragResult.language}) strictly from ${ragResult.sources.length} cited source(s)`
                  : `Direct retrieval from ${ragResult.sources.length} verified local knowledge base source(s)`}
              </p>
            </div>
            <span className="tone-text low">
              <Sparkles size={14} style={{ marginRight: "4px", verticalAlign: "-2px" }} />
              {ragResult.synthesizedBy === "gemini-rag" ? "Gemini RAG" : "Local RAG"}
            </span>
          </div>

          {ragResult.aiNotice && (
            <p className="subtext tone-text moderate">{ragResult.aiNotice}</p>
          )}

          <div className="ai-callout">
            <p className="history-answer" style={{ color: "var(--text)", whiteSpace: "pre-wrap" }}>
              {ragResult.answer}
            </p>
          </div>

          <div className="tool-result-list">
            <h3>Cited Reference Sources</h3>
            {ragResult.sources.map((src, idx) => (
              <div key={src.id} className="tool-result-item form-stack" style={{ gap: "6px" }}>
                <div className="factor-head">
                  <strong>[{idx + 1}] {src.title}</strong>
                  <span className="tabular tone-text low">{src.relevanceScore}% match</span>
                </div>
                <p className="meta-line">
                  <span>{src.source}</span>
                  <span aria-hidden="true">·</span>
                  <span>{src.category}</span>
                </p>
                <p className="subtext">{src.snippet}</p>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="app-card form-stack">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h2>Offline-Ready Reference Library</h2>
            <p className="subtext">Browse curated cybersecurity playbooks anytime — cached by the service worker for offline access</p>
          </div>
        </div>

        <div className="dashboard-filter-bar" role="tablist" aria-label="Knowledge base categories">
          {["All", ...categories].map(cat => (
            <button
              key={cat}
              type="button"
              role="tab"
              aria-selected={selectedCategory === cat}
              className={selectedCategory === cat ? "dashboard-filter-btn active" : "dashboard-filter-btn"}
              onClick={() => setSelectedCategory(cat)}
            >
              {cat}
            </button>
          ))}
        </div>

        <div className="tool-result-list">
          {filteredArticles.map(art => {
            const isOpen = expandedId === art.id;
            return (
              <div key={art.id} className="tool-result-item form-stack" style={{ gap: "8px" }}>
                <div className="factor-head">
                  <div>
                    <strong>{art.title}</strong>
                    <p className="meta-line">
                      <span>{art.source}</span>
                      <span aria-hidden="true">·</span>
                      <span>{art.category}</span>
                    </p>
                  </div>
                  <button
                    type="button"
                    className="secondary-btn compact-btn"
                    onClick={() => setExpandedId(isOpen ? null : art.id)}
                  >
                    {isOpen ? "Hide Guide" : "Read Guide"}
                  </button>
                </div>
                <p className="subtext">{art.summary}</p>
                {isOpen && (
                  <div className="form-stack" style={{ gap: "8px", paddingTop: "6px", borderTop: "1px solid var(--border)" }}>
                    <p className="subtext" style={{ color: "var(--text)" }}>{art.content}</p>
                    <div>
                      <strong style={{ fontSize: "13px" }}>Key Takeaways</strong>
                      {art.keyTakeaways.map((tip, i) => (
                        <p key={i} className="subtext">• {tip}</p>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}


