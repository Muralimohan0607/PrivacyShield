import { useEffect, useState } from "react";
import {
  ShieldAlert, Globe, MailWarning, DatabaseZap, FileSearch,
  Scale, KeyRound, Chrome, ChevronLeft, ChevronRight, Download,
  Copy, RefreshCw, Upload, Check, Sparkles,
  FileText, LifeBuoy, Radar, GraduationCap, Activity, Link2, BookOpen
} from "lucide-react";
import {
  analyzePasswordStrength,
  buildBrowserExtensionManifestBundle,
  computeShortFingerprint,
  generateSecurePassword,
  inspectBrowserPrivacyContext
} from "./cryptoVault";
import { triggerBlobDownload } from "./reportPdf";
import type { CloudAuditLog, CloudSession, RiskLevel } from "./firebase";
import {
  PolicyPdfExplainerTool,
  IncidentResponseTool,
  ThreatIntelligenceTool,
  CyberLearningTutorTool,
  SuspiciousActivityExplainerTool,
  ExplainableAiPanel,
  PhishingSimulationLabTool,
  KnowledgeBaseRagTool,
  type SupportedLanguage,
  type XaiBreakdown
} from "./AiSecurityModules";

export type SecurityToolId =
  | "hub"
  | "threats"
  | "footprint"
  | "phishing"
  | "breach"
  | "pii"
  | "compliance"
  | "password"
  | "browser"
  | "policy"
  | "incident"
  | "threat_intel"
  | "tutor"
  | "activity"
  | "url_scanner"
  | "phishing_lab"
  | "knowledge_base";

type InventoryItemLike = {
  id: string;
  category: string;
  service: string;
  purpose: string;
  shared: boolean;
  protection: string;
  encrypted?: boolean;
  createdAt: string;
};

type Props = {
  activeTool: SecurityToolId;
  onSelectTool: (tool: SecurityToolId) => void;
  inventory: InventoryItemLike[];
  auditLogs: CloudAuditLog[];
  sessions: CloudSession[];
  riskLevel: string;
  riskThreshold: number;
  userEmail: string;
  language: SupportedLanguage;
  onLanguageChange: (lang: SupportedLanguage) => void;
  onEmitAlert: (severity: RiskLevel, category: string, title: string, detail: string) => void;
  onRecordAudit: (action: string, category: string, detail: string, status?: "success" | "warning" | "blocked") => void;
  onQuizCompleted?: (result: { topic: string; score: number; total: number }) => void;
  onSimulationCompleted?: (accuracy: number) => void;
  onTrackToolMetric?: (metric: "messagesScanned" | "urlsScanned" | "highRiskFlagged" | "breachChecks" | "ragQueries") => void;
  quizHistory?: { topic: string; score: number; total: number; createdAt: string }[];
  simulationStats?: { completed: number; avgAccuracy: number };
  completedAuditCount?: number;
  onToast: (msg: string) => void;
};

const toneOf = (level: string) =>
  level === "Critical" || level === "Likely Phishing" || level === "Very Weak"
    ? "critical"
    : level === "High" || level === "Weak"
      ? "high"
      : level === "Moderate" || level === "Suspicious" || level === "Fair"
        ? "moderate"
        : "low";

export function SecurityTools({
  activeTool,
  onSelectTool,
  inventory,
  auditLogs,
  sessions,
  riskLevel,
  riskThreshold,
  userEmail,
  language,
  onLanguageChange,
  onEmitAlert,
  onRecordAudit,
  onQuizCompleted,
  onSimulationCompleted,
  onTrackToolMetric,
  quizHistory = [],
  simulationStats = { completed: 0, avgAccuracy: 0 },
  completedAuditCount = 0,
  onToast
}: Props) {
  /* ---- 1. AI Threat Detection state ---- */
  const [threatBusy, setThreatBusy] = useState(false);
  const [threatReport, setThreatReport] = useState<{
    score: number;
    level: RiskLevel;
    thresholdExceeded: boolean;
    analyzedAt: string;
    findings: { id: string; severity: RiskLevel; title: string; detail: string; recommendation: string }[];
    recommendedActions: string[];
  } | null>(null);

  /* ---- 2. Digital Footprint state ---- */
  const [footprintUrls, setFootprintUrls] = useState("https://github.com/sample-dev\nhttps://linkedin.com/in/demo-user");
  const [footprintBio, setFootprintBio] = useState("");
  const [footprintExternalConsent, setFootprintExternalConsent] = useState(false);
  const [footprintBusy, setFootprintBusy] = useState(false);
  const [footprintReport, setFootprintReport] = useState<{
    scannedAt: string;
    footprintScore: number;
    level: string;
    profiles: { url: string; platform: string; reachable: boolean; exposureLevel: string; findings: string[] }[];
    bioPiiSummary: { exposureScore: number; totalMatches: number; maskedPreview: string } | null;
    recommendations: string[];
  } | null>(null);

  /* ---- 2b. Dedicated URL Scanner state ---- */
  const [urlInput, setUrlInput] = useState("");
  const [urlExternalConsent, setUrlExternalConsent] = useState(false);
  const [urlBusy, setUrlBusy] = useState(false);
  const [urlReport, setUrlReport] = useState<{
    url: string;
    hostname: string;
    protocol: string;
    safetyScore: number;
    riskScore: number;
    riskBand?: string;
    disclaimer?: string;
    verdict: string;
    liveCheck: {
      checked: boolean;
      reachable: boolean;
      statusCode: number | null;
      finalUrl: string | null;
      securityHeaders: { hsts: boolean; csp: boolean; xFrameOptions: boolean; xContentTypeOptions: boolean };
    };
    findings: { severity: string; title: string; detail: string }[];
    xai?: XaiBreakdown;
    guidance: string;
    scannedAt: string;
  } | null>(null);

  /* ---- 3. Phishing Detector state ---- */
  const [phishChannel, setPhishChannel] = useState<"Email" | "SMS" | "WhatsApp">("Email");
  const [phishSender, setPhishSender] = useState("");
  const [phishSubject, setPhishSubject] = useState("");
  const [phishMessage, setPhishMessage] = useState("");
  const [phishBusy, setPhishBusy] = useState(false);
  const [phishResult, setPhishResult] = useState<{
    analysis: {
      score: number;
      riskBand?: string;
      disclaimer?: string;
      verdict: string;
      suspiciousLinks: { url: string; reason: string; points?: number }[];
      indicators: { category: string; severity: string; points?: number; detail: string }[];
      xai?: XaiBreakdown;
      explanation: string;
    };
    aiExplanation: string | null;
  } | null>(null);

  /* ---- 4. Data Breach Monitor state ---- */
  const [breachEmail, setBreachEmail] = useState(userEmail || "demo.user@example.com");
  const [breachExternalConsent, setBreachExternalConsent] = useState(false);
  const [breachBusy, setBreachBusy] = useState(false);
  const [breachReport, setBreachReport] = useState<{
    emailMasked: string;
    lookupFingerprint: string;
    sourceMode: string;
    status: string;
    exposures: { source: string; date: string; severity: string; exposedData: string[]; summary: string }[];
    checkedAt: string;
    recoverySteps: string[];
  } | null>(null);

  /* ---- 7. PII Detection & Masking state ---- */
  const [piiInput, setPiiInput] = useState("");
  const [piiBusy, setPiiBusy] = useState(false);
  const [piiResult, setPiiResult] = useState<{
    exposureScore: number;
    level: string;
    matches: { type: string; classification: string; preview: string; count: number }[];
    maskedText: string;
  } | null>(null);

  /* ---- 9. Privacy Compliance state ---- */
  const [policyText, setPolicyText] = useState("");
  const [retentionDays, setRetentionDays] = useState(180);
  const [hasExplicitConsent, setHasExplicitConsent] = useState(true);
  const [complianceBusy, setComplianceBusy] = useState(false);
  const [complianceReport, setComplianceReport] = useState<{
    complianceScore: number;
    status: string;
    checks: { framework: string; control: string; passed: boolean; guidance: string }[];
    redFlags: string[];
    retentionSummary: string;
  } | null>(null);
  const [gdprDpdpChecks, setGdprDpdpChecks] = useState<Record<string, boolean>>({
    "gdpr-consent": true,
    "gdpr-minimization": true,
    "gdpr-erasure": false,
    "dpdp-notice": true,
    "dpdp-grievance": false,
    "dpdp-breach": false
  });

  /* ---- 11. Password Security Analyzer state (in-memory only, never persisted) ---- */
  const [pwdInput, setPwdInput] = useState("");
  const [pwdHash, setPwdHash] = useState<string | undefined>(undefined);
  const [testedHashes, setTestedHashes] = useState<Set<string>>(() => new Set());
  const [genLength, setGenLength] = useState(18);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genNums, setGenNums] = useState(true);
  const [genSyms, setGenSyms] = useState(true);
  const [generatedPwd, setGeneratedPwd] = useState("");

  /* ---- 12. Browser Privacy Protection state ---- */
  const [trackerInput, setTrackerInput] = useState(
    "https://doubleclick.net/ads.js\nhttps://connect.facebook.net/en_US/fbevents.js\nhttps://www.google-analytics.com/analytics.js"
  );
  const [browserReport, setBrowserReport] = useState(() =>
    inspectBrowserPrivacyContext("doubleclick.net connect.facebook.net google-analytics.com")
  );

  const [toolError, setToolError] = useState<string | null>(null);

  useEffect(() => {
    setToolError(null);
  }, [activeTool]);

  useEffect(() => {
    let active = true;
    if (!pwdInput) {
      setPwdHash(undefined);
      return;
    }
    computeShortFingerprint(pwdInput)
      .then(h => {
        if (active) setPwdHash(h);
      })
      .catch(() => {
        if (active) setPwdHash(undefined);
      });
    return () => {
      active = false;
    };
  }, [pwdInput]);

  const pwdAnalysis = analyzePasswordStrength(pwdInput, testedHashes, pwdHash);

  async function runThreatDetection() {
    setThreatBusy(true);
    setToolError(null);
    try {
      const r = await fetch("/api/threats/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          inventory,
          recentActivities: auditLogs.slice(0, 25).map(l => ({
            action: l.action,
            timestamp: l.createdAt,
            device: l.device,
            status: l.status
          })),
          riskThreshold
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Threat analysis failed");
      setThreatReport(data.report);
      onRecordAudit("AI Threat Detection", "Security", `Risk score ${data.report.score}/100 (${data.report.level})`, "success");
      if (data.report.thresholdExceeded) {
        onEmitAlert(
          data.report.level,
          "Threat Detection",
          `Risk threshold exceeded (${data.report.score}/100)`,
          `Your current threat score crossed your configured alert threshold of ${riskThreshold}.`
        );
      }
      onToast("Threat analysis completed");
    } catch (err) {
      setToolError(err instanceof Error ? err.message : "Could not run threat analysis.");
    } finally {
      setThreatBusy(false);
    }
  }

  async function runFootprintScan(e: React.FormEvent) {
    e.preventDefault();
    setFootprintBusy(true);
    setToolError(null);
    try {
      const urls = footprintUrls
        .split(/\r?\n|,/)
        .map(u => u.trim())
        .filter(Boolean)
        .slice(0, 5);
      if (urls.length === 0) throw new Error("Enter at least one public profile URL.");
      const r = await fetch("/api/footprint/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          urls,
          publicBioText: footprintBio,
          externalConsent: footprintExternalConsent
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Footprint scan failed");
      setFootprintReport(data.report);
      onRecordAudit("Digital Footprint Scan", "Scanner", `Scanned ${urls.length} profile URL(s), score ${data.report.footprintScore}/100`, "success");
      onToast("Digital footprint report ready");
    } catch (err) {
      setToolError(err instanceof Error ? err.message : "Could not scan digital footprint.");
    } finally {
      setFootprintBusy(false);
    }
  }

  async function runUrlScan(e: React.FormEvent, overrideUrl?: string) {
    e.preventDefault();
    const target = (overrideUrl ?? urlInput).trim();
    if (!target) {
      setToolError("Enter a website URL to scan.");
      return;
    }
    setUrlBusy(true);
    setToolError(null);
    try {
      const r = await fetch("/api/url/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: target,
          externalConsent: urlExternalConsent
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "URL scan failed");
      setUrlReport(data.report);
      onTrackToolMetric?.("urlsScanned");
      if (data.report.riskScore >= 61) {
        onTrackToolMetric?.("highRiskFlagged");
      }
      onRecordAudit(
        "URL Safety Scan",
        "Scanner",
        `${data.report.hostname}: ${data.report.verdict} (${data.report.safetyScore}/100 safety)`,
        data.report.riskScore >= 60 ? "warning" : "success"
      );
      if (data.report.riskScore >= 60) {
        onEmitAlert("High", "URL Scanner", `High-risk website detected (${data.report.hostname})`, data.report.guidance);
      }
      onToast(`URL scan complete: ${data.report.verdict}`);
    } catch (err) {
      setToolError(err instanceof Error ? err.message : "Could not scan URL.");
    } finally {
      setUrlBusy(false);
    }
  }

  async function runPhishingCheck(e: React.FormEvent) {
    e.preventDefault();
    setPhishBusy(true);
    setToolError(null);
    try {
      const r = await fetch("/api/phishing/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sender: phishSender,
          subject: phishSubject ? `[${phishChannel}] ${phishSubject}` : `[${phishChannel} message]`,
          message: phishMessage,
          language
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Phishing scan failed");
      setPhishResult(data);
      onTrackToolMetric?.("messagesScanned");
      if (data.analysis.score >= 61) {
        onTrackToolMetric?.("highRiskFlagged");
      }
      onRecordAudit("Phishing & Scam Check", "Scanner", `Verdict: ${data.analysis.verdict} (${data.analysis.score}/100)`, data.analysis.score >= 60 ? "warning" : "success");
      if (data.analysis.score >= 60) {
        onEmitAlert("High", "Phishing Detector", "High-risk phishing message detected", data.analysis.explanation);
      }
    } catch (err) {
      setToolError(err instanceof Error ? err.message : "Could not analyze message.");
    } finally {
      setPhishBusy(false);
    }
  }

  async function runBreachCheck(e: React.FormEvent) {
    e.preventDefault();
    setBreachBusy(true);
    setToolError(null);
    try {
      const r = await fetch("/api/breach/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: breachEmail,
          externalConsent: breachExternalConsent
        })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Breach check failed");
      setBreachReport(data.report);
      onTrackToolMetric?.("breachChecks");
      onRecordAudit("Data Breach Check", "Monitor", `${data.report.emailMasked}: ${data.report.status}`, data.report.exposures.length > 0 ? "warning" : "success");
      if (data.report.exposures.length > 0) {
        onEmitAlert(
          "High",
          "Breach Monitor",
          `Potential breach exposure for ${data.report.emailMasked}`,
          `${data.report.exposures.length} matching advisory source(s) found. Rotate reused passwords and enable MFA.`
        );
      }
    } catch (err) {
      setToolError(err instanceof Error ? err.message : "Could not check breach exposure.");
    } finally {
      setBreachBusy(false);
    }
  }

  async function runPiiScan(e: React.FormEvent) {
    e.preventDefault();
    setPiiBusy(true);
    setToolError(null);
    try {
      const r = await fetch("/api/pii/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: piiInput })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "PII scan failed");
      setPiiResult(data.result);
      onRecordAudit("PII Scan & Masking", "Privacy", `Detected ${data.result.matches.length} PII type(s), exposure ${data.result.exposureScore}/100`, "success");
    } catch (err) {
      setToolError(err instanceof Error ? err.message : "Could not scan text for PII.");
    } finally {
      setPiiBusy(false);
    }
  }

  function handlePiiFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 200_000) {
      setToolError("Please upload a text file smaller than 200 KB.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result.slice(0, 24000) : "";
      setPiiInput(text);
      onToast(`Loaded ${file.name}`);
    };
    reader.readAsText(file);
  }

  async function runComplianceCheck(e: React.FormEvent) {
    e.preventDefault();
    setComplianceBusy(true);
    setToolError(null);
    try {
      const r = await fetch("/api/compliance/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ policyText, retentionDays, hasExplicitConsent })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Compliance check failed");
      setComplianceReport(data.report);
      onRecordAudit("Compliance Analysis", "Compliance", `GDPR/DPDP alignment ${data.report.complianceScore}%`, "success");
    } catch (err) {
      setToolError(err instanceof Error ? err.message : "Could not analyze privacy policy.");
    } finally {
      setComplianceBusy(false);
    }
  }

  function recordPasswordFingerprint() {
    if (!pwdHash) return;
    setTestedHashes(prev => {
      const next = new Set(prev);
      next.add(pwdHash);
      return next;
    });
    setPwdInput("");
    onToast("Fingerprint checked (plaintext cleared & never stored)");
  }

  function handleGeneratePassword() {
    const next = generateSecurePassword({
      length: genLength,
      uppercase: genUpper,
      lowercase: genLower,
      numbers: genNums,
      symbols: genSyms
    });
    setGeneratedPwd(next);
  }

  function downloadExtensionBundle() {
    const bundle = buildBrowserExtensionManifestBundle();
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
    triggerBlobDownload(blob, "privacyshield-browser-extension-mv3.json");
    onRecordAudit("Extension Export", "Browser Guard", "Downloaded Manifest V3 extension package", "success");
    onToast("Extension bundle downloaded");
  }

  const toolsCatalog: {
    id: SecurityToolId;
    title: string;
    subtitle: string;
    icon: typeof ShieldAlert;
    tone: string;
  }[] = [
    { id: "phishing", title: "Threat & Scam Analyzer (XAI)", subtitle: "Inspect suspicious emails, SMS & WhatsApp with Explainable AI", icon: MailWarning, tone: "amber" },
    { id: "url_scanner", title: "Website URL Scanner (XAI)", subtitle: "Check link safety, HTTPS headers & explainable risk score", icon: Link2, tone: "teal" },
    { id: "knowledge_base", title: "RAG Knowledge Base", subtitle: "Source-cited OWASP, NIST, CERT-In & DPDP security answers", icon: BookOpen, tone: "blue" },
    { id: "phishing_lab", title: "AI Phishing Simulation Lab", subtitle: "Safe fictional scam drills to practice spotting red flags", icon: Sparkles, tone: "amber" },
    { id: "tutor", title: "Learning Path & Cyber Quiz", subtitle: "Adaptive roadmap & Beginner / Intermediate / Advanced quizzes", icon: GraduationCap, tone: "teal" },
    { id: "password", title: "Password Strength Checker", subtitle: "100% local strength, entropy check & secure generator", icon: KeyRound, tone: "teal" },
    { id: "breach", title: "Data Breach Monitor", subtitle: "Consent-gated email exposure check & recovery guidance", icon: DatabaseZap, tone: "teal" },
    { id: "incident", title: "Incident Response Center", subtitle: "AI recovery playbooks & interactive containment checklists", icon: LifeBuoy, tone: "amber" },
    { id: "policy", title: "AI Privacy Policy Explainer", subtitle: "Upload PDFs or legal terms in plain language", icon: FileText, tone: "blue" },
    { id: "pii", title: "Personal Data Exposure", subtitle: "Detect & mask emails, phones, addresses, IDs", icon: FileSearch, tone: "blue" },
    { id: "footprint", title: "Digital Footprint Investigator", subtitle: "Scan public profile links & exposure", icon: Globe, tone: "teal" },
    { id: "threat_intel", title: "Threat Intelligence Explainer", subtitle: "Emerging cyber threats & IOC lookup", icon: Radar, tone: "amber" },
    { id: "activity", title: "Suspicious Activity Explainer", subtitle: "Explain unusual login & audit patterns", icon: Activity, tone: "blue" },
    { id: "threats", title: "AI Threat Detection", subtitle: "Unusual risks & access patterns (0–100)", icon: ShieldAlert, tone: "amber" },
    { id: "compliance", title: "Compliance Analyzer", subtitle: "GDPR & DPDP Act consent checklists", icon: Scale, tone: "slate" },
    { id: "browser", title: "Browser Privacy Guard", subtitle: "Trackers, cookies & MV3 extension", icon: Chrome, tone: "slate" }
  ];

  if (activeTool === "hub") {
    return (
      <div className="screen-stack">
        <div className="screen-title-row">
          <div>
            <h1>AI Security Suite</h1>
            <p className="subtext">16 interactive cybersecurity, Explainable AI, RAG knowledge base, URL safety, phishing simulation, and privacy tools.</p>
          </div>
        </div>

        <div className="tools-hub-grid">
          {toolsCatalog.map(tool => {
            const Icon = tool.icon;
            return (
              <button
                key={tool.id}
                type="button"
                className="tool-hub-card"
                onClick={() => onSelectTool(tool.id)}
              >
                <span className={`tile-icon ${tool.tone}`}>
                  <Icon size={20} />
                </span>
                <div className="tool-hub-copy">
                  <strong>{tool.title}</strong>
                  <span>{tool.subtitle}</span>
                </div>
                <ChevronRight size={16} className="chevron" />
              </button>
            );
          })}
        </div>
      </div>
    );
  }

  return (
    <div className="screen-stack">
      <div className="tool-back-row">
        <button type="button" className="link-btn" onClick={() => onSelectTool("hub")}>
          <ChevronLeft size={16} />
          <span>All Security Tools</span>
        </button>
      </div>

      {toolError && (
        <div className="inline-alert" role="alert">
          <div>
            <strong>Unable to complete scan</strong>
            <p>{toolError}</p>
          </div>
        </div>
      )}

      {/* 1. AI-BASED PRIVACY THREAT DETECTION */}
      {activeTool === "threats" && (
        <div className="screen-stack">
          <section className="app-card">
            <div className="card-header">
              <div>
                <h1>AI Privacy Threat Detection</h1>
                <p className="subtext">Detects unusual sharing exposure, control gaps, and suspicious access patterns across your workspace.</p>
              </div>
            </div>
            <button type="button" className="primary-btn full-mobile" onClick={runThreatDetection} disabled={threatBusy}>
              <ShieldAlert size={18} />
              <span>{threatBusy ? "Scanning threat signals..." : "Run Threat Detection"}</span>
            </button>
          </section>

          {threatReport && (
            <>
              <section className="app-card">
                <div className="meter-numbers">
                  <div>
                    <strong className={`tabular tone-text ${toneOf(threatReport.level)}`}>{threatReport.score}/100</strong>
                    <span>Threat Risk Score ({threatReport.level})</span>
                  </div>
                  <span className="subtext">Alert threshold: {riskThreshold}</span>
                </div>
                <div className="progress-track">
                  <div className="progress-fill warm" style={{ width: `${threatReport.score}%` }} />
                </div>
                {threatReport.thresholdExceeded && (
                  <p className="subtext tone-text high" style={{ marginTop: "10px" }}>
                    Risk threshold exceeded — a real-time security alert has been logged.
                  </p>
                )}
              </section>

              <section className="app-card">
                <h2>Detected Findings</h2>
                <div className="tool-result-list">
                  {threatReport.findings.map(f => (
                    <div key={f.id} className="tool-result-item">
                      <div className="factor-head">
                        <strong>{f.title}</strong>
                        <span className={`tone-text ${toneOf(f.severity)}`}>{f.severity}</span>
                      </div>
                      <p className="subtext">{f.detail}</p>
                      <p className="subtext" style={{ color: "var(--accent)", marginTop: "4px" }}>
                        Action: {f.recommendation}
                      </p>
                    </div>
                  ))}
                </div>
              </section>
            </>
          )}
        </div>
      )}

      {/* 2. DIGITAL FOOTPRINT SCANNER */}
      {activeTool === "footprint" && (
        <div className="screen-stack">
          <form className="app-card form-stack" onSubmit={runFootprintScan}>
            <div>
              <h1>Digital Footprint Scanner</h1>
              <p className="subtext">Scan public profile links (GitHub, LinkedIn, X, Reddit, etc.) and public bios for exposed personal info.</p>
            </div>
            <label className="field">
              <span>Public profile URLs (one per line, max 5)</span>
              <textarea
                rows={3}
                value={footprintUrls}
                onChange={e => setFootprintUrls(e.target.value)}
                placeholder="https://github.com/username"
              />
            </label>
            <label className="field">
              <span>Optional public bio or about text to check for PII</span>
              <textarea
                rows={3}
                value={footprintBio}
                onChange={e => setFootprintBio(e.target.value)}
                placeholder="Paste your public social bio to check for over-sharing..."
              />
            </label>
            <label className="consent-box">
              <input
                type="checkbox"
                checked={footprintExternalConsent}
                onChange={e => setFootprintExternalConsent(e.target.checked)}
              />
              <span>
                <strong>External scan consent (optional):</strong> Allow PrivacyShield to perform a read-only check on allowlisted public profile hosts. Leave unchecked for 100% local URL &amp; bio pattern analysis.
              </span>
            </label>
            <button type="submit" className="primary-btn full-mobile" disabled={footprintBusy}>
              <Globe size={18} />
              <span>{footprintBusy ? "Scanning footprint..." : "Scan Digital Footprint"}</span>
            </button>
          </form>

          {footprintReport && (
            <section className="app-card">
              <div className="card-header">
                <div>
                  <h2>Footprint Score: <span className={`tabular tone-text ${toneOf(footprintReport.level)}`}>{footprintReport.footprintScore}/100</span></h2>
                  <p className="subtext">{footprintReport.level} public exposure</p>
                </div>
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(footprintReport, null, 2)], { type: "application/json" });
                    triggerBlobDownload(blob, `digital-footprint-report-${new Date().toISOString().slice(0, 10)}.json`);
                    onToast("Footprint report downloaded");
                  }}
                >
                  <Download size={15} />
                  <span>Report</span>
                </button>
              </div>
              <div className="tool-result-list">
                {footprintReport.profiles.map((p, idx) => (
                  <div key={`${p.url}-${idx}`} className="tool-result-item">
                    <div className="factor-head">
                      <strong>{p.platform}</strong>
                      <span className={`tone-text ${toneOf(p.exposureLevel)}`}>{p.exposureLevel}</span>
                    </div>
                    <p className="subtext">{p.url}</p>
                    {p.findings.map((f, i) => (
                      <p key={i} className="subtext">• {f}</p>
                    ))}
                  </div>
                ))}
              </div>
              {footprintReport.bioPiiSummary && (
                <div className="tool-result-item" style={{ marginTop: "12px" }}>
                  <strong>Public Bio Exposure ({footprintReport.bioPiiSummary.exposureScore}/100)</strong>
                  <p className="subtext">Masked preview: {footprintReport.bioPiiSummary.maskedPreview}</p>
                </div>
              )}
            </section>
          )}
        </div>
      )}

      {/* 3. AI PHISHING & SCAM ANALYZER (Email, SMS, WhatsApp) */}
      {activeTool === "phishing" && (
        <div className="screen-stack">
          <form className="app-card form-stack" onSubmit={runPhishingCheck}>
            <div>
              <h1>AI Phishing & Scam Analyzer</h1>
              <p className="subtext">Paste suspicious emails, SMS texts, or WhatsApp messages to detect phishing indicators, malicious links, and impersonation.</p>
            </div>
            <div className="segmented-bar" role="tablist" aria-label="Message channel">
              {(["Email", "SMS", "WhatsApp"] as const).map(ch => (
                <button
                  key={ch}
                  type="button"
                  role="tab"
                  aria-selected={phishChannel === ch}
                  className={phishChannel === ch ? "seg-btn active" : "seg-btn"}
                  onClick={() => setPhishChannel(ch)}
                >
                  {ch}
                </button>
              ))}
            </div>
            <div className="two-col-fields">
              <label className="field">
                <span>{phishChannel === "Email" ? "Sender email or name (optional)" : `${phishChannel} sender name / number (optional)`}</span>
                <input
                  value={phishSender}
                  onChange={e => setPhishSender(e.target.value)}
                  placeholder={phishChannel === "Email" ? "Example: bank-support@gmail.com" : "Example: Unknown Bank Support"}
                />
              </label>
              <label className="field">
                <span>{phishChannel === "Email" ? "Subject line (optional)" : "Message topic (optional)"}</span>
                <input
                  value={phishSubject}
                  onChange={e => setPhishSubject(e.target.value)}
                  placeholder="Example: Urgent: KYC or parcel delivery"
                />
              </label>
            </div>
            <label className="field">
              <span>{phishChannel} message text</span>
              <textarea
                required
                rows={4}
                value={phishMessage}
                onChange={e => setPhishMessage(e.target.value)}
                placeholder={`Paste the suspicious ${phishChannel} message here (remove any real passwords or OTPs)...`}
              />
            </label>
            <div className="hero-actions" style={{ marginTop: "4px" }}>
              <button type="submit" className="primary-btn full-mobile" disabled={phishBusy}>
                <MailWarning size={18} />
                <span>{phishBusy ? "Analyzing message..." : `Analyze ${phishChannel}`}</span>
              </button>
              <button
                type="button"
                className="secondary-btn full-mobile"
                onClick={() => {
                  setPhishChannel("WhatsApp");
                  setPhishSender("Bank KYC Desk (Unknown Number)");
                  setPhishSubject("Urgent WhatsApp KYC Suspension");
                  setPhishMessage("URGENT: Your bank account will be frozen in 2 hours. Tap http://secure-bank-kyc.xyz/verify and share your 6-digit OTP to keep access.");
                }}
              >
                Sample WhatsApp scam
              </button>
            </div>
          </form>

          {phishResult && (
            <>
              {phishResult.analysis.xai && (
                <ExplainableAiPanel
                  riskScore={phishResult.analysis.score}
                  riskBand={phishResult.analysis.riskBand || phishResult.analysis.verdict}
                  disclaimer={phishResult.analysis.disclaimer}
                  xai={phishResult.analysis.xai}
                />
              )}

              <section className="app-card">
                <div className="factor-head">
                  <h2>Verdict: <span className={`tone-text ${toneOf(phishResult.analysis.verdict)}`}>{phishResult.analysis.verdict}</span></h2>
                  <strong className="tabular">{phishResult.analysis.score}/100 risk</strong>
                </div>

                {phishResult.aiExplanation && (
                  <div className="ai-callout">
                    <div className="meta-line" style={{ color: "var(--accent)", marginBottom: "6px" }}>
                      <Sparkles size={14} />
                      <span>Gemini AI Explanation</span>
                    </div>
                    <p className="history-answer" style={{ color: "var(--text)" }}>{phishResult.aiExplanation}</p>
                  </div>
                )}

                {phishResult.analysis.suspiciousLinks.length > 0 && (
                  <div className="tool-result-list" style={{ marginTop: "12px" }}>
                    <h3>Suspicious links found</h3>
                    {phishResult.analysis.suspiciousLinks.map((lnk, idx) => (
                      <div key={idx} className="tool-result-item">
                        <div className="factor-head">
                          <strong className="tone-text critical" style={{ wordBreak: "break-all" }}>{lnk.url}</strong>
                          {typeof lnk.points === "number" && (
                            <span className="tabular subtext">+{lnk.points} pts</span>
                          )}
                        </div>
                        <p className="subtext">{lnk.reason}</p>
                      </div>
                    ))}
                  </div>
                )}

                <div className="tool-result-list" style={{ marginTop: "12px" }}>
                  <h3>Scored Indicators</h3>
                  {phishResult.analysis.indicators.map((ind, idx) => (
                    <div key={idx} className="tool-result-item">
                      <div className="factor-head">
                        <strong>{ind.category}</strong>
                        <span className={`tabular tone-text ${toneOf(ind.severity)}`}>
                          {typeof ind.points === "number" ? `+${ind.points} pts · ` : ""}{ind.severity}
                        </span>
                      </div>
                      <p className="subtext">{ind.detail}</p>
                    </div>
                  ))}
                </div>
              </section>
            </>
          )}
        </div>
      )}

      {/* 4. DATA BREACH EXPOSURE MONITOR */}
      {activeTool === "breach" && (
        <div className="screen-stack">
          <form className="app-card form-stack" onSubmit={runBreachCheck}>
            <div>
              <h1>Data Breach Exposure Monitor</h1>
              <p className="subtext">Check an email address against supported breach notification sources and get step-by-step recovery guidance.</p>
            </div>
            <label className="field">
              <span>Email address to check</span>
              <input
                type="email"
                required
                value={breachEmail}
                onChange={e => setBreachEmail(e.target.value)}
                placeholder="name@example.com"
              />
            </label>
            <label className="consent-box">
              <input
                type="checkbox"
                checked={breachExternalConsent}
                onChange={e => setBreachExternalConsent(e.target.checked)}
              />
              <span>
                <strong>External breach API consent (optional):</strong> Allow querying Have I Been Pwned if <code>HIBP_API_KEY</code> is configured on the server. Leave unchecked to check only the local breach advisory directory.
              </span>
            </label>
            <button type="submit" className="primary-btn full-mobile" disabled={breachBusy}>
              <DatabaseZap size={18} />
              <span>{breachBusy ? "Checking sources..." : "Check Exposure"}</span>
            </button>
          </form>

          {breachReport && (
            <section className="app-card">
              <div className="card-header">
                <div>
                  <h2>{breachReport.status}</h2>
                  <p className="subtext">{breachReport.emailMasked} · {breachReport.sourceMode}</p>
                </div>
              </div>

              {breachReport.exposures.length > 0 ? (
                <div className="tool-result-list">
                  {breachReport.exposures.map((ex, i) => (
                    <div key={i} className="tool-result-item">
                      <div className="factor-head">
                        <strong>{ex.source}</strong>
                        <span className={`tone-text ${toneOf(ex.severity)}`}>{ex.severity} · {ex.date}</span>
                      </div>
                      <p className="subtext">{ex.summary}</p>
                      <p className="subtext">Exposed fields: {ex.exposedData.join(", ")}</p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="subtext tone-text low">No matches found in the checked breach sources.</p>
              )}

              <div className="tool-result-list" style={{ marginTop: "14px" }}>
                <h3>Recommended recovery steps</h3>
                {breachReport.recoverySteps.map((step, i) => (
                  <p key={i} className="subtext">• {step}</p>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      {/* 7. AUTOMATIC PII DETECTION & MASKING */}
      {activeTool === "pii" && (
        <div className="screen-stack">
          <form className="app-card form-stack" onSubmit={runPiiScan}>
            <div>
              <h1>Automatic PII Detector & Masker</h1>
              <p className="subtext">Detect names, emails, phone numbers, and ID numbers in text or uploaded files, classify sensitivity, and redact them safely.</p>
            </div>
            <label className="field">
              <span>Paste text or upload a .txt / .csv / .json file</span>
              <textarea
                required
                rows={5}
                value={piiInput}
                onChange={e => setPiiInput(e.target.value)}
                placeholder="Example: Customer: Maya Patel, email maya.patel@example.com, phone +1 415-555-0199"
              />
            </label>
            <div className="hero-actions" style={{ marginTop: "4px" }}>
              <button type="submit" className="primary-btn full-mobile" disabled={piiBusy}>
                <FileSearch size={18} />
                <span>{piiBusy ? "Scanning PII..." : "Detect & Mask PII"}</span>
              </button>
              <label className="secondary-btn full-mobile" style={{ cursor: "pointer" }}>
                <Upload size={16} />
                <span>Upload Text File</span>
                <input type="file" accept=".txt,.csv,.json,.md" onChange={handlePiiFileUpload} hidden />
              </label>
            </div>
          </form>

          {piiResult && (
            <section className="app-card">
              <div className="card-header">
                <div>
                  <h2>Exposure Score: <span className={`tabular tone-text ${toneOf(piiResult.level)}`}>{piiResult.exposureScore}/100</span></h2>
                  <p className="subtext">{piiResult.matches.length} sensitive data category(ies) classified</p>
                </div>
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => {
                    navigator.clipboard?.writeText(piiResult.maskedText);
                    onToast("Masked text copied");
                  }}
                >
                  <Copy size={15} />
                  <span>Copy Masked</span>
                </button>
              </div>

              {piiResult.matches.length > 0 && (
                <div className="tool-result-list">
                  {piiResult.matches.map((m, idx) => (
                    <div key={idx} className="tool-result-item">
                      <div className="factor-head">
                        <strong>{m.type} ({m.count})</strong>
                        <span className={`tone-text ${m.classification === "High-Risk PII" ? "critical" : "moderate"}`}>
                          {m.classification}
                        </span>
                      </div>
                      <p className="subtext">Sample preview: {m.preview}</p>
                    </div>
                  ))}
                </div>
              )}

              <label className="field" style={{ marginTop: "14px" }}>
                <span>Redacted output</span>
                <textarea readOnly rows={5} value={piiResult.maskedText} />
              </label>
            </section>
          )}
        </div>
      )}

      {/* 9. PRIVACY COMPLIANCE ANALYZER (GDPR & DPDP ACT) */}
      {activeTool === "compliance" && (
        <div className="screen-stack">
          <form className="app-card form-stack" onSubmit={runComplianceCheck}>
            <div>
              <h1>Privacy Compliance Analyzer</h1>
              <p className="subtext">Evaluate privacy policies, consent controls, and data retention against GDPR and India DPDP Act principles.</p>
            </div>
            <label className="field">
              <span>Privacy policy excerpt</span>
              <textarea
                required
                rows={5}
                value={policyText}
                onChange={e => setPolicyText(e.target.value)}
                placeholder="Paste a service's privacy policy text to check consent, retention, user rights, and third-party sharing..."
              />
            </label>
            <div className="two-col-fields">
              <label className="field">
                <span>Data retention period (days)</span>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={e => setRetentionDays(Number(e.target.value) || 90)}
                />
              </label>
              <label className="switch-row" style={{ alignSelf: "end" }}>
                <span>Explicit opt-in consent collected</span>
                <input
                  type="checkbox"
                  checked={hasExplicitConsent}
                  onChange={e => setHasExplicitConsent(e.target.checked)}
                />
              </label>
            </div>
            <button type="submit" className="primary-btn full-mobile" disabled={complianceBusy}>
              <Scale size={18} />
              <span>{complianceBusy ? "Analyzing policy..." : "Analyze Compliance"}</span>
            </button>
          </form>

          {complianceReport && (
            <section className="app-card">
              <div className="card-header">
                <div>
                  <h2>Alignment: <span className="tabular tone-text low">{complianceReport.complianceScore}%</span></h2>
                  <p className="subtext">{complianceReport.status} · {complianceReport.retentionSummary}</p>
                </div>
              </div>
              {complianceReport.redFlags.length > 0 && (
                <div className="inline-alert" style={{ marginBottom: "14px" }}>
                  <div>
                    <strong>Red flags detected</strong>
                    {complianceReport.redFlags.map((rf, i) => (
                      <p key={i}>• {rf}</p>
                    ))}
                  </div>
                </div>
              )}
              <div className="tool-result-list">
                {complianceReport.checks.map((c, idx) => (
                  <div key={idx} className="tool-result-item">
                    <div className="factor-head">
                      <strong>{c.control}</strong>
                      <span className={c.passed ? "tone-text low" : "tone-text high"}>
                        {c.passed ? "Present" : "Missing"}
                      </span>
                    </div>
                    <p className="subtext">{c.framework} · {c.guidance}</p>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="app-card">
            <h2>GDPR & DPDP Act Interactive Checklist</h2>
            <p className="subtext" style={{ marginBottom: "10px" }}>Track consent and retention readiness for your apps</p>
            <div className="tap-list">
              {[
                { id: "gdpr-consent", label: "GDPR Art. 6 — Specific, freely given consent recorded before data collection" },
                { id: "gdpr-minimization", label: "GDPR Art. 5 — Only strictly necessary personal fields are retained" },
                { id: "gdpr-erasure", label: "GDPR Art. 17 — Right-to-erasure deletion workflow tested" },
                { id: "dpdp-notice", label: "DPDP Act Sec. 5 — Clear plain-language notice provided prior to consent" },
                { id: "dpdp-grievance", label: "DPDP Act Sec. 13 — Grievance redressal contact published" },
                { id: "dpdp-breach", label: "DPDP Act Sec. 8(6) — Security breach notification response plan ready" }
              ].map(item => {
                const checked = Boolean(gdprDpdpChecks[item.id]);
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={checked ? "tap-row completed" : "tap-row"}
                    onClick={() => setGdprDpdpChecks(prev => ({ ...prev, [item.id]: !prev[item.id] }))}
                  >
                    <span className={checked ? "check-box checked" : "check-box"}>
                      {checked && <Check size={14} />}
                    </span>
                    <span className="row-text">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </section>
        </div>
      )}

      {/* 11. PASSWORD SECURITY ANALYZER (ZERO PLAINTEXT STORAGE) */}
      {activeTool === "password" && (
        <div className="screen-stack">
          <section className="app-card form-stack">
            <div>
              <h1>Password Security Analyzer</h1>
              <p className="subtext">Runs 100% inside your browser. Plaintext passwords are never sent to any server or stored anywhere.</p>
            </div>
            <label className="field">
              <span>Test password strength</span>
              <input
                type="password"
                autoComplete="new-password"
                value={pwdInput}
                onChange={e => setPwdInput(e.target.value)}
                placeholder="Type a password to estimate strength..."
              />
            </label>

            <div className="meter-block" style={{ marginBottom: "4px" }}>
              <div className="meter-numbers">
                <div>
                  <strong className={`tabular tone-text ${toneOf(pwdAnalysis.label)}`}>{pwdAnalysis.score}/100</strong>
                  <span>{pwdAnalysis.label}</span>
                </div>
                <span className="subtext tabular">
                  {pwdAnalysis.entropyBits} bits · Est. crack: {pwdAnalysis.crackEstimate}
                </span>
              </div>
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${pwdAnalysis.score}%` }} />
              </div>
            </div>

            {pwdAnalysis.warnings.length > 0 && (
              <div className="tool-result-list">
                {pwdAnalysis.warnings.map((w, i) => (
                  <p key={i} className="subtext tone-text high">• {w}</p>
                ))}
              </div>
            )}
            {pwdAnalysis.passedChecks.length > 0 && (
              <div className="tool-result-list">
                {pwdAnalysis.passedChecks.map((p, i) => (
                  <p key={i} className="subtext tone-text low">✓ {p}</p>
                ))}
              </div>
            )}

            {pwdInput && (
              <button type="button" className="secondary-btn full-mobile" onClick={recordPasswordFingerprint}>
                Check Reuse & Clear Input
              </button>
            )}
          </section>

          <section className="app-card form-stack">
            <h2>Cryptographic Password Generator</h2>
            <p className="subtext">Generated locally using Web Crypto (`crypto.getRandomValues`).</p>
            <label className="field">
              <span>Length: {genLength} characters</span>
              <input
                type="range"
                min={10}
                max={36}
                value={genLength}
                onChange={e => setGenLength(Number(e.target.value))}
              />
            </label>
            <div className="check-grid">
              <label className="switch-row"><span>Uppercase (A-Z)</span><input type="checkbox" checked={genUpper} onChange={e => setGenUpper(e.target.checked)} /></label>
              <label className="switch-row"><span>Lowercase (a-z)</span><input type="checkbox" checked={genLower} onChange={e => setGenLower(e.target.checked)} /></label>
              <label className="switch-row"><span>Numbers (0-9)</span><input type="checkbox" checked={genNums} onChange={e => setGenNums(e.target.checked)} /></label>
              <label className="switch-row"><span>Symbols (!@#$)</span><input type="checkbox" checked={genSyms} onChange={e => setGenSyms(e.target.checked)} /></label>
            </div>
            <div className="hero-actions" style={{ marginTop: "4px" }}>
              <button type="button" className="primary-btn full-mobile" onClick={handleGeneratePassword}>
                <RefreshCw size={16} />
                <span>Generate Password</span>
              </button>
              {generatedPwd && (
                <button
                  type="button"
                  className="secondary-btn full-mobile"
                  onClick={() => {
                    navigator.clipboard?.writeText(generatedPwd);
                    onToast("Generated password copied");
                  }}
                >
                  <Copy size={16} />
                  <span>Copy</span>
                </button>
              )}
            </div>
            {generatedPwd && (
              <div className="mono-box">{generatedPwd}</div>
            )}
          </section>
        </div>
      )}

      {/* 12. BROWSER PRIVACY PROTECTION */}
      {activeTool === "browser" && (
        <div className="screen-stack">
          <section className="app-card form-stack">
            <div className="card-header" style={{ marginBottom: 0 }}>
              <div>
                <h1>Browser Privacy Protection</h1>
                <p className="subtext">Inspect active browser cookies, scan third-party tracker scripts, and export the Chrome/Edge Manifest V3 Guard extension.</p>
              </div>
            </div>

            <div className="profile-stats">
              <div className="profile-stat">
                <strong className="tabular">{browserReport.currentCookieCount}</strong>
                <span>Site cookies</span>
              </div>
              <div className="profile-stat">
                <strong className="tabular">{browserReport.localStorageKeys}</strong>
                <span>Storage keys</span>
              </div>
              <div className="profile-stat">
                <strong className="tabular">{browserReport.detectedTrackers.length}</strong>
                <span>Trackers found</span>
              </div>
            </div>

            <label className="field">
              <span>Inspect third-party script hosts or site URLs</span>
              <textarea
                rows={3}
                value={trackerInput}
                onChange={e => setTrackerInput(e.target.value)}
              />
            </label>

            <div className="hero-actions" style={{ marginTop: "4px" }}>
              <button
                type="button"
                className="primary-btn full-mobile"
                onClick={() => {
                  setBrowserReport(inspectBrowserPrivacyContext(trackerInput));
                  onToast("Tracker inspection updated");
                }}
              >
                <Chrome size={16} />
                <span>Inspect Trackers</span>
              </button>
              <button type="button" className="secondary-btn full-mobile" onClick={downloadExtensionBundle}>
                <Download size={16} />
                <span>Download MV3 Extension</span>
              </button>
            </div>
          </section>

          <section className="app-card">
            <h2>Detected Third-Party Trackers</h2>
            {browserReport.detectedTrackers.length === 0 ? (
              <p className="subtext tone-text low">No known advertising or fingerprinting trackers matched.</p>
            ) : (
              <div className="tool-result-list">
                {browserReport.detectedTrackers.map(t => (
                  <div key={t.host} className="tool-result-item">
                    <div className="factor-head">
                      <strong>{t.host}</strong>
                      <span className={`tone-text ${toneOf(t.risk)}`}>{t.risk}</span>
                    </div>
                    <p className="subtext">{t.category}</p>
                  </div>
                ))}
              </div>
            )}

            <div className="tool-result-list" style={{ marginTop: "14px" }}>
              <h3>Privacy recommendations</h3>
              {browserReport.recommendations.map((rec, i) => (
                <p key={i} className="subtext">• {rec}</p>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* 6. AI PRIVACY POLICY EXPLAINER (PDF + Plain Language) */}
      {activeTool === "policy" && (
        <PolicyPdfExplainerTool
          language={language}
          onLanguageChange={onLanguageChange}
          onRecordAudit={onRecordAudit}
          onToast={onToast}
        />
      )}

      {/* 7. AI INCIDENT RESPONSE ASSISTANT */}
      {activeTool === "incident" && (
        <IncidentResponseTool
          language={language}
          onRecordAudit={onRecordAudit}
          onToast={onToast}
        />
      )}

      {/* 10. AI THREAT INTELLIGENCE EXPLAINER */}
      {activeTool === "threat_intel" && (
        <ThreatIntelligenceTool
          language={language}
          onRecordAudit={onRecordAudit}
        />
      )}

      {/* 13. AI CYBERSECURITY LEARNING TUTOR & PERSONALIZED LEARNING PATH */}
      {activeTool === "tutor" && (
        <CyberLearningTutorTool
          riskLevel={riskLevel}
          language={language}
          quizHistory={quizHistory}
          simulationStats={simulationStats}
          completedAuditCount={completedAuditCount}
          onOpenPhishingLab={() => onSelectTool("phishing_lab")}
          onRecordAudit={onRecordAudit}
          onQuizCompleted={onQuizCompleted}
          onToast={onToast}
        />
      )}

      {/* 14. AI SUSPICIOUS ACTIVITY EXPLAINER */}
      {activeTool === "activity" && (
        <SuspiciousActivityExplainerTool
          auditLogs={auditLogs}
          sessions={sessions}
          language={language}
          onRecordAudit={onRecordAudit}
          onToast={onToast}
        />
      )}

      {/* 15. DEDICATED WEBSITE URL SAFETY SCANNER */}
      {activeTool === "url_scanner" && (
        <div className="screen-stack">
          <form className="app-card form-stack" onSubmit={runUrlScan}>
            <div>
              <h1>Website URL Scanner</h1>
              <p className="subtext">
                Check any link for HTTPS encryption, domain spoofing, suspicious redirects, and optional live HTTP security headers before opening it.
              </p>
            </div>
            <label className="field">
              <span>Website link or domain</span>
              <input
                type="text"
                value={urlInput}
                onChange={e => setUrlInput(e.target.value)}
                placeholder="https://example.com"
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <label className="consent-box">
              <input
                type="checkbox"
                checked={urlExternalConsent}
                onChange={e => setUrlExternalConsent(e.target.checked)}
              />
              <span>
                <strong>External header probe consent (optional):</strong> Allow PrivacyShield&apos;s server to send a read-only HEAD request to check HSTS, CSP, and redirect headers. Leave unchecked for 100% offline/local URL analysis.
              </span>
            </label>
            <div className="tool-actions-row">
              <button type="submit" className="primary-btn" disabled={urlBusy}>
                <Link2 size={17} />
                <span>{urlBusy ? "Scanning URL..." : "Check Website Safety"}</span>
              </button>
              <button
                type="button"
                className="secondary-btn compact-btn"
                onClick={e => {
                  const sample = "https://google.com";
                  setUrlInput(sample);
                  runUrlScan(e, sample);
                }}
                disabled={urlBusy}
              >
                Test Safe Link
              </button>
              <button
                type="button"
                className="secondary-btn compact-btn"
                onClick={e => {
                  const sample = "http://sbi-kyc-verify.login-update.xyz/otp?token=123";
                  setUrlInput(sample);
                  runUrlScan(e, sample);
                }}
                disabled={urlBusy}
              >
                Test Suspicious Link
              </button>
            </div>
          </form>

          {urlReport && (
            <>
              {urlReport.xai && (
                <ExplainableAiPanel
                  riskScore={urlReport.riskScore}
                  riskBand={urlReport.riskBand || urlReport.verdict}
                  disclaimer={urlReport.disclaimer}
                  xai={urlReport.xai}
                />
              )}

              <section className="app-card">
                <div className="meter-numbers">
                  <div>
                    <strong className={`tabular tone-text ${toneOf(urlReport.riskScore >= 81 ? "Critical" : urlReport.riskScore >= 61 ? "High" : urlReport.riskScore >= 31 ? "Moderate" : "Low")}`}>
                      {urlReport.safetyScore}/100 Safety
                    </strong>
                    <span>
                      {urlReport.riskBand || urlReport.verdict} ({urlReport.riskScore}/100 risk) · {urlReport.protocol}
                    </span>
                  </div>
                  <span className="subtext">{urlReport.hostname}</span>
                </div>
                <div className="progress-track">
                  <div
                    className={urlReport.safetyScore >= 70 ? "progress-fill" : "progress-fill warm"}
                    style={{ width: `${urlReport.safetyScore}%` }}
                  />
                </div>

                {urlReport.liveCheck.checked && (
                  <div className="url-headers-grid">
                    <div className="url-header-stat">
                      <span className="subtext">Reachability</span>
                      <strong className="tabular">
                        {urlReport.liveCheck.reachable
                          ? `HTTP ${urlReport.liveCheck.statusCode ?? "OK"}`
                          : "Unreachable / blocked"}
                      </strong>
                    </div>
                    <div className="url-header-stat">
                      <span className="subtext">HSTS</span>
                      <strong>{urlReport.liveCheck.securityHeaders.hsts ? "Enabled" : "Not present"}</strong>
                    </div>
                    <div className="url-header-stat">
                      <span className="subtext">CSP</span>
                      <strong>{urlReport.liveCheck.securityHeaders.csp ? "Enabled" : "Not present"}</strong>
                    </div>
                    <div className="url-header-stat">
                      <span className="subtext">Clickjack Guard</span>
                      <strong>{urlReport.liveCheck.securityHeaders.xFrameOptions ? "Enabled" : "Not present"}</strong>
                    </div>
                  </div>
                )}
              </section>
            </>
          )}
        </div>
      )}

      {/* 16. AI PHISHING SIMULATION LAB (Safe Fictional Drills) */}
      {activeTool === "phishing_lab" && (
        <PhishingSimulationLabTool
          language={language}
          onRecordAudit={onRecordAudit}
          onSimulationCompleted={onSimulationCompleted}
          onToast={onToast}
        />
      )}

      {/* 17. RAG-POWERED CYBERSECURITY KNOWLEDGE BASE */}
      {activeTool === "knowledge_base" && (
        <KnowledgeBaseRagTool
          language={language}
          onRecordAudit={(action, category, detail, status) => {
            onTrackToolMetric?.("ragQueries");
            onRecordAudit(action, category, detail, status);
          }}
          onToast={onToast}
        />
      )}
    </div>
  );
}
