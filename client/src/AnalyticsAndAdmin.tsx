import { useMemo, useState } from "react";
import {
  ShieldCheck, KeyRound, Laptop, BellRing, ClipboardList,
  Download, Building2, Plus, Trash2, Check, AlertTriangle, TrendingUp, TrendingDown, Minus
} from "lucide-react";
import type {
  CloudAlert,
  CloudAssessment,
  CloudAuditLog,
  CloudOrgIncident,
  CloudOrgMember,
  CloudSession,
  RiskLevel
} from "./firebase";
import { triggerBlobDownload } from "./reportPdf";

/* -------------------------------------------------------------------------- */
/* 14. Predictive Privacy Risk Analytics + SVG Trend Chart                    */
/* -------------------------------------------------------------------------- */
export function RiskTrendChart({ scanHistory }: { scanHistory: CloudAssessment[] }) {
  const analytics = useMemo(() => {
    const ordered = [...scanHistory].sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
    if (ordered.length === 0) {
      return {
        points: [{ label: "Current", score: 38, forecast: false }],
        forecast: [38, 38, 38],
        trend: "Stable" as const,
        slope: 0,
        insight: "Run 2 or more privacy scans to visualize historical trends and forecast future exposure."
      };
    }

    const n = ordered.length;
    let sumX = 0, sumY = 0, sumXY = 0, sumXX = 0;
    ordered.forEach((item, idx) => {
      sumX += idx;
      sumY += item.score;
      sumXY += idx * item.score;
      sumXX += idx * idx;
    });
    const denom = n * sumXX - sumX * sumX || 1;
    const slope = n > 1 ? (n * sumXY - sumX * sumY) / denom : 0;
    const intercept = (sumY - slope * sumX) / n;

    const forecast = [0, 1, 2].map(step =>
      Math.max(0, Math.min(100, Math.round(intercept + slope * (n + step))))
    );
    const trend: "Increasing" | "Improving" | "Stable" =
      slope >= 2 ? "Increasing" : slope <= -2 ? "Improving" : "Stable";

    const historyPts = ordered.slice(-7).map((item, idx) => ({
      label: `S${idx + 1}`,
      score: item.score,
      forecast: false
    }));
    const forecastPts = forecast.map((score, idx) => ({
      label: `+${idx + 1}`,
      score,
      forecast: true
    }));

    const insight =
      trend === "Increasing"
        ? `Risk is trending upward (+${slope.toFixed(1)} pts/scan). Review unverified shared apps to prevent further exposure.`
        : trend === "Improving"
          ? `Privacy risk is trending downward (${slope.toFixed(1)} pts/scan) — your safeguards are working.`
          : "Your privacy risk score has remained steady across recent scans.";

    return {
      points: [...historyPts, ...forecastPts],
      forecast,
      trend,
      slope: Number(slope.toFixed(1)),
      insight
    };
  }, [scanHistory]);

  const width = 420;
  const height = 150;
  const padX = 24;
  const padY = 18;
  const pts = analytics.points;
  const stepX = pts.length > 1 ? (width - padX * 2) / (pts.length - 1) : 0;

  const coords = pts.map((pt, idx) => ({
    ...pt,
    x: padX + idx * stepX,
    y: height - padY - (pt.score / 100) * (height - padY * 2)
  }));

  const histCoords = coords.filter(c => !c.forecast);
  const foreCoords = coords.filter(c => c.forecast);
  const histPath = histCoords.map((c, i) => `${i === 0 ? "M" : "L"} ${c.x} ${c.y}`).join(" ");
  const forePath =
    histCoords.length > 0 && foreCoords.length > 0
      ? `M ${histCoords[histCoords.length - 1].x} ${histCoords[histCoords.length - 1].y} ` +
        foreCoords.map(c => `L ${c.x} ${c.y}`).join(" ")
      : "";

  return (
    <section className="app-card">
      <div className="card-header">
        <div>
          <h2>Predictive Risk Analytics</h2>
          <p className="subtext">Historical risk scores & 3-scan exposure forecast</p>
        </div>
        <span
          className={`meta-line tone-text ${
            analytics.trend === "Increasing" ? "high" : analytics.trend === "Improving" ? "low" : "moderate"
          }`}
        >
          {analytics.trend === "Increasing" ? (
            <TrendingUp size={15} />
          ) : analytics.trend === "Improving" ? (
            <TrendingDown size={15} />
          ) : (
            <Minus size={15} />
          )}
          <span>{analytics.trend}</span>
        </span>
      </div>

      <div className="trend-chart-wrap">
        <svg viewBox={`0 0 ${width} ${height}`} className="trend-svg" role="img" aria-label="Privacy risk trend and forecast">
          {[25, 50, 75].map(val => {
            const y = height - padY - (val / 100) * (height - padY * 2);
            return (
              <line
                key={val}
                x1={padX}
                x2={width - padX}
                y1={y}
                y2={y}
                stroke="rgba(148,175,214,0.14)"
                strokeDasharray="3 3"
              />
            );
          })}
          {histPath && <path d={histPath} fill="none" stroke="#22bfa9" strokeWidth="2.5" strokeLinecap="round" />}
          {forePath && (
            <path d={forePath} fill="none" stroke="#f2a95c" strokeWidth="2.2" strokeDasharray="5 4" strokeLinecap="round" />
          )}
          {coords.map((c, idx) => (
            <g key={idx}>
              <circle cx={c.x} cy={c.y} r="4" fill={c.forecast ? "#f2a95c" : "#22bfa9"} />
              <text x={c.x} y={height - 3} textAnchor="middle" fill="#93a4bc" fontSize="9">
                {c.label}
              </text>
            </g>
          ))}
        </svg>
      </div>

      <p className="subtext" style={{ marginTop: "10px" }}>
        {analytics.insight}
      </p>
      <p className="meta-line" style={{ marginTop: "6px" }}>
        <span>Forecast next 3 scans:</span>
        <strong className="tabular">{analytics.forecast.join(" → ")}</strong>
      </p>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* 6. Zero-Trust Authentication (MFA, Step-Up Re-Auth, Sessions)              */
/* -------------------------------------------------------------------------- */
export function ZeroTrustPanel({
  signedIn,
  mfaVerified,
  sessions,
  currentSessionId,
  onVerifyMfa,
  onStepUpReauth,
  onRevokeSession
}: {
  signedIn: boolean;
  mfaVerified: boolean;
  sessions: CloudSession[];
  currentSessionId: string;
  onVerifyMfa: (code: string) => void;
  onStepUpReauth: () => Promise<void>;
  onRevokeSession: (id: string) => void;
}) {
  const [mfaCode, setMfaCode] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);

  return (
    <section className="app-card form-stack">
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div>
          <h2>Zero-Trust Authentication</h2>
          <p className="subtext">MFA verification, step-up re-authentication, and active session management</p>
        </div>
        <span className={`meta-line tone-text ${mfaVerified ? "low" : "moderate"}`}>
          <ShieldCheck size={15} />
          <span>{mfaVerified ? "MFA Verified" : "MFA Pending"}</span>
        </span>
      </div>

      <div className="two-col-fields">
        <div className="zt-box">
          <strong>Multi-Factor Verification</strong>
          <p className="subtext">Enter a 6-digit authenticator code to mark this session MFA-verified.</p>
          <div className="inline-input-row">
            <input
              type="text"
              inputMode="numeric"
              maxLength={6}
              value={mfaCode}
              onChange={e => setMfaCode(e.target.value.replace(/\D/g, ""))}
              placeholder="6-digit code"
            />
            <button
              type="button"
              className="primary-btn"
              disabled={mfaCode.length !== 6}
              onClick={() => {
                onVerifyMfa(mfaCode);
                setMfaCode("");
              }}
            >
              Verify
            </button>
          </div>
        </div>

        <div className="zt-box">
          <strong>Step-Up Re-Authentication</strong>
          <p className="subtext">Re-verify your identity before performing sensitive vault or admin actions.</p>
          <button
            type="button"
            className="secondary-btn full"
            disabled={reauthBusy}
            onClick={async () => {
              setReauthBusy(true);
              try {
                await onStepUpReauth();
              } finally {
                setReauthBusy(false);
              }
            }}
          >
            <KeyRound size={15} />
            <span>{reauthBusy ? "Verifying..." : signedIn ? "Re-authenticate with Google" : "Verify Guest Session"}</span>
          </button>
        </div>
      </div>

      <div>
        <h3 style={{ marginBottom: "8px" }}>Device & Session History ({sessions.length})</h3>
        <div className="tool-result-list">
          {sessions.map(s => (
            <div key={s.id} className="tool-result-item session-row">
              <div className="row-icon">
                <Laptop size={16} />
              </div>
              <div className="row-body">
                <strong>
                  {s.device} {s.id === currentSessionId ? "(This device)" : ""}
                </strong>
                <span className="meta-line">
                  <span>{s.browser}</span>
                  <span>·</span>
                  <span className={s.status === "active" ? "tone-text low" : "tone-text critical"}>{s.status}</span>
                  <span>·</span>
                  <span>{s.mfaVerified ? "MFA verified" : "Standard"}</span>
                </span>
              </div>
              {s.status === "active" && s.id !== currentSessionId && (
                <button type="button" className="danger-btn compact-btn" onClick={() => onRevokeSession(s.id)}>
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* 10 & 13. Real-Time Security Alerts + Security Audit & Activity Logs        */
/* -------------------------------------------------------------------------- */
export function AlertsAndAuditPanel({
  alerts,
  auditLogs,
  riskThreshold,
  onChangeThreshold,
  onAcknowledgeAlert,
  onAcknowledgeAllAlerts,
  onToast
}: {
  alerts: CloudAlert[];
  auditLogs: CloudAuditLog[];
  riskThreshold: number;
  onChangeThreshold: (v: number) => void;
  onAcknowledgeAlert: (id: string) => void;
  onAcknowledgeAllAlerts?: () => void;
  onToast: (msg: string) => void;
}) {
  const openAlerts = alerts.filter(a => !a.acknowledged);

  function exportAuditReport() {
    const payload = {
      app: "PrivacyShield Security Audit Report",
      exportedAt: new Date().toISOString(),
      riskThreshold,
      openAlerts: openAlerts.length,
      alerts,
      auditLogs
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    triggerBlobDownload(blob, `privacyshield-audit-report-${new Date().toISOString().slice(0, 10)}.json`);
    onToast("Audit report downloaded");
  }

  return (
    <div className="desktop-split">
      <section className="app-card form-stack">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h2>Real-Time Security Alerts</h2>
            <p className="subtext">Suspicious activity, breach matches & risk threshold alerts</p>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <span className="meta-line tabular">{openAlerts.length} active</span>
            {openAlerts.length > 0 && onAcknowledgeAllAlerts && (
              <button
                type="button"
                className="link-btn compact-link"
                onClick={onAcknowledgeAllAlerts}
              >
                <Check size={14} /> Dismiss All
              </button>
            )}
          </div>
        </div>

        <label className="field">
          <span>Risk threshold alert trigger: {riskThreshold}/100</span>
          <input
            type="range"
            min={20}
            max={90}
            step={5}
            value={riskThreshold}
            onChange={e => onChangeThreshold(Number(e.target.value))}
          />
        </label>

        {alerts.length === 0 ? (
          <p className="subtext">No security alerts triggered yet.</p>
        ) : (
          <div className="tool-result-list">
            {alerts.slice(0, 8).map(alert => (
              <div key={alert.id} className="tool-result-item">
                <div className="factor-head">
                  <strong>
                    <BellRing size={13} style={{ marginRight: "6px", verticalAlign: "-2px" }} />
                    {alert.title}
                  </strong>
                  <span className={`tone-text ${alert.severity === "Critical" ? "critical" : alert.severity === "High" ? "high" : "moderate"}`}>
                    {alert.severity}
                  </span>
                </div>
                <p className="subtext">{alert.detail}</p>
                <div className="factor-head" style={{ marginTop: "6px" }}>
                  <span className="subtext">{new Date(alert.createdAt).toLocaleString()}</span>
                  {!alert.acknowledged ? (
                    <button type="button" className="link-btn compact-link" onClick={() => onAcknowledgeAlert(alert.id)}>
                      <Check size={14} /> Acknowledge
                    </button>
                  ) : (
                    <span className="subtext">Acknowledged</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="app-card form-stack">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h2>Security Audit & Activity Logs</h2>
            <p className="subtext">Login, logout, scans, vault changes & security settings</p>
          </div>
          <button type="button" className="secondary-btn compact-btn" onClick={exportAuditReport}>
            <Download size={14} />
            <span>Audit JSON</span>
          </button>
        </div>

        {auditLogs.length === 0 ? (
          <p className="subtext">Activity logs will appear here as you use PrivacyShield.</p>
        ) : (
          <div className="tool-result-list">
            {auditLogs.slice(0, 10).map(log => (
              <div key={log.id} className="tool-result-item">
                <div className="factor-head">
                  <strong>
                    <ClipboardList size={13} style={{ marginRight: "6px", verticalAlign: "-2px" }} />
                    {log.action}
                  </strong>
                  <span className={log.status === "warning" ? "tone-text high" : log.status === "blocked" ? "tone-text critical" : "tone-text low"}>
                    {log.status}
                  </span>
                </div>
                <p className="subtext">{log.detail}</p>
                <p className="meta-line">
                  <span>{log.category}</span>
                  <span>·</span>
                  <span>{log.device}</span>
                  <span>·</span>
                  <span>{new Date(log.createdAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
                </p>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 15. Admin & Organization Security Dashboard                                */
/* -------------------------------------------------------------------------- */
export function AdminOrgDashboard({
  isAdmin,
  members,
  incidents,
  onAddMember,
  onToggleMemberRole,
  onToggleMemberStatus,
  onDeleteMember,
  onAddIncident,
  onAdvanceIncidentStatus
}: {
  isAdmin: boolean;
  members: CloudOrgMember[];
  incidents: CloudOrgIncident[];
  onAddMember: (m: Omit<CloudOrgMember, "id" | "createdAt">) => Promise<void>;
  onToggleMemberRole: (m: CloudOrgMember) => Promise<void>;
  onToggleMemberStatus: (m: CloudOrgMember) => Promise<void>;
  onDeleteMember: (id: string) => Promise<void>;
  onAddIncident: (inc: Omit<CloudOrgIncident, "id" | "createdAt">) => Promise<void>;
  onAdvanceIncidentStatus: (inc: CloudOrgIncident) => Promise<void>;
}) {
  const [memberName, setMemberName] = useState("");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberDept, setMemberDept] = useState("Engineering");
  const [memberRole, setMemberRole] = useState<"Admin" | "Analyst" | "Member">("Member");

  const [incTitle, setIncTitle] = useState("");
  const [incSeverity, setIncSeverity] = useState<RiskLevel>("High");
  const [incSummary, setIncSummary] = useState("");

  const avgRisk = members.length
    ? Math.round(members.reduce((sum, m) => sum + m.riskScore, 0) / members.length)
    : 0;
  const mfaPct = members.length
    ? Math.round((members.filter(m => m.mfaEnabled).length / members.length) * 100)
    : 0;
  const openIncidents = incidents.filter(i => i.status !== "Resolved").length;

  return (
    <div className="screen-stack">
      <div className="screen-title-row">
        <div>
          <h1>Organization Security Dashboard</h1>
          <p className="subtext">
            {isAdmin
              ? "Verified Admin workspace — synced privately with Firestore RBAC."
              : "Organization preview mode. Sign in with the admin Google account to persist organization changes to Firestore."}
          </p>
        </div>
      </div>

      <section className="quick-grid">
        <div className="quick-tile static-kpi">
          <span className="tile-icon teal"><Building2 size={20} /></span>
          <div className="tile-copy">
            <strong className="tabular">{members.length}</strong>
            <span>Org members</span>
          </div>
        </div>
        <div className="quick-tile static-kpi">
          <span className="tile-icon blue"><ShieldCheck size={20} /></span>
          <div className="tile-copy">
            <strong className="tabular">{mfaPct}%</strong>
            <span>MFA adoption</span>
          </div>
        </div>
        <div className="quick-tile static-kpi">
          <span className="tile-icon amber"><AlertTriangle size={20} /></span>
          <div className="tile-copy">
            <strong className="tabular">{avgRisk}/100</strong>
            <span>Avg risk score</span>
          </div>
        </div>
        <div className="quick-tile static-kpi">
          <span className="tile-icon slate"><BellRing size={20} /></span>
          <div className="tile-copy">
            <strong className="tabular">{openIncidents}</strong>
            <span>Open incidents</span>
          </div>
        </div>
      </section>

      <div className="desktop-split">
        {/* User & Role Management */}
        <section className="app-card form-stack">
          <h2>User & Role Management</h2>
          <form
            className="form-stack"
            onSubmit={async e => {
              e.preventDefault();
              if (!memberName.trim() || !memberEmail.trim()) return;
              await onAddMember({
                name: memberName.trim(),
                email: memberEmail.trim(),
                department: memberDept.trim() || "General",
                role: memberRole,
                mfaEnabled: true,
                riskScore: 24,
                status: "Active"
              });
              setMemberName("");
              setMemberEmail("");
            }}
          >
            <div className="two-col-fields">
              <label className="field">
                <span>Member name</span>
                <input required value={memberName} onChange={e => setMemberName(e.target.value)} placeholder="Alex Morgan" />
              </label>
              <label className="field">
                <span>Work email (demo)</span>
                <input required type="email" value={memberEmail} onChange={e => setMemberEmail(e.target.value)} placeholder="alex@example.org" />
              </label>
            </div>
            <div className="two-col-fields">
              <label className="field">
                <span>Department</span>
                <input value={memberDept} onChange={e => setMemberDept(e.target.value)} />
              </label>
              <label className="field">
                <span>Role</span>
                <select value={memberRole} onChange={e => setMemberRole(e.target.value as "Admin" | "Analyst" | "Member")}>
                  <option>Member</option>
                  <option>Analyst</option>
                  <option>Admin</option>
                </select>
              </label>
            </div>
            <button type="submit" className="primary-btn full-mobile">
              <Plus size={16} />
              <span>Add Member</span>
            </button>
          </form>

          <div className="tool-result-list">
            {members.map(m => (
              <div key={m.id} className="tool-result-item">
                <div className="factor-head">
                  <strong>{m.name}</strong>
                  <span className={m.status === "Active" ? "tone-text low" : "tone-text critical"}>{m.role} · {m.status}</span>
                </div>
                <p className="subtext">{m.email} · {m.department} · Risk {m.riskScore}/100 · {m.mfaEnabled ? "MFA On" : "MFA Off"}</p>
                <div className="chat-history-actions" style={{ marginTop: "6px" }}>
                  <button type="button" className="link-btn compact-link" onClick={() => onToggleMemberRole(m)}>
                    Cycle role
                  </button>
                  <button type="button" className="link-btn compact-link" onClick={() => onToggleMemberStatus(m)}>
                    {m.status === "Active" ? "Suspend" : "Activate"}
                  </button>
                  <button type="button" className="icon-touch-btn danger-icon" aria-label={`Remove ${m.name}`} onClick={() => onDeleteMember(m.id)}>
                    <Trash2 size={15} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Incident Reporting */}
        <section className="app-card form-stack">
          <h2>Security Incident Reporting</h2>
          <form
            className="form-stack"
            onSubmit={async e => {
              e.preventDefault();
              if (!incTitle.trim() || !incSummary.trim()) return;
              await onAddIncident({
                title: incTitle.trim(),
                severity: incSeverity,
                status: "Open",
                reportedBy: isAdmin ? "Security Admin" : "Workspace Reviewer",
                summary: incSummary.trim()
              });
              setIncTitle("");
              setIncSummary("");
            }}
          >
            <label className="field">
              <span>Incident title</span>
              <input required value={incTitle} onChange={e => setIncTitle(e.target.value)} placeholder="Example: Phishing campaign targeting finance" />
            </label>
            <label className="field">
              <span>Severity</span>
              <select value={incSeverity} onChange={e => setIncSeverity(e.target.value as RiskLevel)}>
                <option>Low</option>
                <option>Moderate</option>
                <option>High</option>
                <option>Critical</option>
              </select>
            </label>
            <label className="field">
              <span>Incident summary & containment notes</span>
              <textarea required rows={3} value={incSummary} onChange={e => setIncSummary(e.target.value)} placeholder="Describe affected scope and actions taken..." />
            </label>
            <button type="submit" className="primary-btn full-mobile">
              <Plus size={16} />
              <span>Log Security Incident</span>
            </button>
          </form>

          <div className="tool-result-list">
            {incidents.map(inc => (
              <div key={inc.id} className="tool-result-item">
                <div className="factor-head">
                  <strong>{inc.title}</strong>
                  <span className={inc.status === "Resolved" ? "tone-text low" : "tone-text high"}>
                    {inc.severity} · {inc.status}
                  </span>
                </div>
                <p className="subtext">{inc.summary}</p>
                <div className="factor-head" style={{ marginTop: "6px" }}>
                  <span className="subtext">{new Date(inc.createdAt).toLocaleDateString()}</span>
                  {inc.status !== "Resolved" && (
                    <button type="button" className="link-btn compact-link" onClick={() => onAdvanceIncidentStatus(inc)}>
                      Mark {inc.status === "Open" ? "Investigating" : "Resolved"}
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Interactive Security Dashboard Charts & Recent Activity                    */
/* -------------------------------------------------------------------------- */
export type ThreatAnalysisMetrics = {
  messagesScanned: number;
  urlsScanned: number;
  highRiskFlagged: number;
  breachChecks: number;
  ragQueries: number;
};

export function SecurityAnalyticsCharts({
  scanHistory,
  latestRisk,
  metrics,
  auditLogs,
  completedAudit,
  totalAudit,
  onOpenTool
}: {
  scanHistory: CloudAssessment[];
  latestRisk: number;
  metrics: ThreatAnalysisMetrics;
  auditLogs: CloudAuditLog[];
  completedAudit: number;
  totalAudit: number;
  onOpenTool: (tool: "phishing" | "url_scanner" | "breach" | "knowledge_base") => void;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [activeBarKey, setActiveBarKey] = useState<string | null>(null);

  const trendPoints = useMemo(() => {
    const ordered = [...scanHistory]
      .sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt))
      .slice(-8);
    if (ordered.length === 0) {
      return [
        { label: "Baseline", score: Math.max(0, 100 - latestRisk), risk: latestRisk, date: "Today" }
      ];
    }
    return ordered.map((item, idx) => ({
      label: `Scan ${idx + 1}`,
      score: Math.max(0, Math.min(100, 100 - item.score)),
      risk: item.score,
      date: new Date(item.createdAt).toLocaleDateString([], { month: "short", day: "numeric" })
    }));
  }, [scanHistory, latestRisk]);

  const width = 440;
  const height = 165;
  const padX = 28;
  const padY = 22;
  const stepX = trendPoints.length > 1 ? (width - padX * 2) / (trendPoints.length - 1) : 0;
  const coords = trendPoints.map((pt, idx) => ({
    ...pt,
    x: trendPoints.length === 1 ? width / 2 : padX + idx * stepX,
    y: height - padY - (pt.score / 100) * (height - padY * 2)
  }));
  const linePath = coords.map((c, i) => `${i === 0 ? "M" : "L"} ${c.x} ${c.y}`).join(" ");
  const areaPath =
    coords.length > 1
      ? `${linePath} L ${coords[coords.length - 1].x} ${height - padY} L ${coords[0].x} ${height - padY} Z`
      : "";

  const activePoint = hoveredIdx !== null ? coords[hoveredIdx] : coords[coords.length - 1];

  const barItems = [
    { key: "messages", label: "Messages Analyzed", value: metrics.messagesScanned, tone: "#38bdf8", tool: "phishing" as const },
    { key: "urls", label: "URLs Scanned", value: metrics.urlsScanned, tone: "#22bfa9", tool: "url_scanner" as const },
    { key: "flagged", label: "High-Risk Flagged", value: metrics.highRiskFlagged, tone: "#f87171", tool: "phishing" as const },
    { key: "breach", label: "Breach Checks", value: metrics.breachChecks, tone: "#f59e0b", tool: "breach" as const },
    { key: "rag", label: "RAG KB Queries", value: metrics.ragQueries, tone: "#818cf8", tool: "knowledge_base" as const }
  ];
  const maxBar = Math.max(1, ...barItems.map(b => b.value));
  const totalScansRun =
    metrics.messagesScanned + metrics.urlsScanned + metrics.breachChecks + metrics.ragQueries;
  const auditPct = totalAudit > 0 ? Math.round((completedAudit / totalAudit) * 100) : 0;

  return (
    <div className="dashboard-charts-grid">
      {/* Interactive Security Score Trend Chart */}
      <section className="app-card form-stack">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h2>Security Score Trend</h2>
            <p className="subtext">Hover or tap data points to inspect scan snapshots</p>
          </div>
          {activePoint && (
            <span className="tabular tone-text low" style={{ fontWeight: 700, fontSize: "13px" }}>
              {activePoint.date}: {activePoint.score}/100
            </span>
          )}
        </div>

        <div className="trend-chart-wrap">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="trend-svg"
            role="img"
            aria-label="Interactive security score trend chart"
          >
            <defs>
              <linearGradient id="psScoreFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#22bfa9" stopOpacity="0.34" />
                <stop offset="100%" stopColor="#22bfa9" stopOpacity="0.02" />
              </linearGradient>
            </defs>
            {[25, 50, 75, 100].map(val => {
              const y = height - padY - (val / 100) * (height - padY * 2);
              return (
                <g key={val}>
                  <line
                    x1={padX}
                    x2={width - padX}
                    y1={y}
                    y2={y}
                    stroke="rgba(148,175,214,0.14)"
                    strokeDasharray="3 3"
                  />
                  <text x={4} y={y + 3} fill="#93a4bc" fontSize="9">
                    {val}
                  </text>
                </g>
              );
            })}
            {areaPath && <path d={areaPath} fill="url(#psScoreFill)" />}
            {linePath && (
              <path
                d={linePath}
                fill="none"
                stroke="#22bfa9"
                strokeWidth="2.6"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}
            {coords.map((c, idx) => {
              const isSelected = hoveredIdx === idx || (hoveredIdx === null && idx === coords.length - 1);
              return (
                <g
                  key={idx}
                  style={{ cursor: "pointer" }}
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  onClick={() => setHoveredIdx(idx)}
                >
                  <circle
                    cx={c.x}
                    cy={c.y}
                    r={isSelected ? 6 : 4}
                    fill={isSelected ? "#5eead4" : "#22bfa9"}
                    stroke="#090f1a"
                    strokeWidth="2"
                  />
                  <text x={c.x} y={height - 4} textAnchor="middle" fill="#93a4bc" fontSize="9">
                    {c.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div className="factor-head">
          <span className="subtext">Privacy audit progress</span>
          <strong className="tabular">{auditPct}% ({completedAudit}/{totalAudit})</strong>
        </div>
        <div className="progress-track" role="progressbar" aria-valuenow={auditPct} aria-valuemin={0} aria-valuemax={100}>
          <div className="progress-fill" style={{ width: `${auditPct}%` }} />
        </div>
      </section>

      {/* Interactive Threat Analysis Statistics Bar Chart */}
      <section className="app-card form-stack">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h2>Threat Analysis Statistics</h2>
            <p className="subtext">Live telemetry across your scanners and RAG knowledge base</p>
          </div>
          <span className="tabular subtext">{totalScansRun} total runs</span>
        </div>

        <div className="bar-chart-list" role="list" aria-label="Threat analysis breakdown">
          {barItems.map(item => {
            const pct = item.value > 0 ? Math.max(8, Math.round((item.value / maxBar) * 100)) : 4;
            const highlighted = activeBarKey === item.key;
            return (
              <button
                key={item.key}
                type="button"
                className={highlighted ? "bar-chart-row active" : "bar-chart-row"}
                onMouseEnter={() => setActiveBarKey(item.key)}
                onMouseLeave={() => setActiveBarKey(null)}
                onClick={() => onOpenTool(item.tool)}
              >
                <div className="factor-head">
                  <span>{item.label}</span>
                  <strong className="tabular">{item.value}</strong>
                </div>
                <div className="bar-chart-track">
                  <div
                    className="bar-chart-fill"
                    style={{ width: `${pct}%`, background: item.tone }}
                  />
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Recent Security Activities Feed */}
      <section className="app-card form-stack dashboard-activity-wide">
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div>
            <h2>Recent Security Activities</h2>
            <p className="subtext">Real-time chronological audit trail across scans, vault actions, and learning drills</p>
          </div>
          <span className="tabular subtext">{auditLogs.length} logged</span>
        </div>

        {auditLogs.length === 0 ? (
          <p className="subtext">Run a URL scan, message check, or privacy scan to populate live security activity.</p>
        ) : (
          <div className="activity-feed-list">
            {auditLogs.slice(0, 6).map(log => (
              <div key={log.id} className="activity-feed-item">
                <span
                  className={`activity-dot ${
                    log.status === "warning" ? "warn" : log.status === "blocked" ? "danger" : "ok"
                  }`}
                  aria-hidden="true"
                />
                <div className="activity-feed-copy">
                  <div className="factor-head">
                    <strong>{log.action}</strong>
                    <span className="subtext tabular">
                      {new Date(log.createdAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                    </span>
                  </div>
                  <p className="subtext">{log.detail}</p>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

