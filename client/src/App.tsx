import { useEffect, useMemo, useRef, useState } from "react";
import type { User } from "firebase/auth";
import {
  ShieldCheck, ShieldAlert, Home, FolderLock, ScanSearch, MessageSquare, UserRound,
  Bell, Plus, ArrowUpRight, Check, AlertTriangle, LockKeyhole,
  ChevronRight, Pencil, Trash2, Search, Send, FileText, Download,
  Smartphone, MapPin, Mail, ShoppingBag, UserCircle, Layers, X, RotateCcw,
  History, LogIn, LogOut, Clock, Building2, Lock, Unlock,
  Mic, MicOff, Volume2, VolumeX, Languages, Sparkles,
  Link2, KeyRound, ClipboardCheck, GraduationCap, LifeBuoy, SlidersHorizontal, Sun, Moon,
  BookOpen, DatabaseZap, PanelLeftClose, PanelLeftOpen
} from "lucide-react";
import { downloadPrivacyPdfReport, triggerBlobDownload } from "./reportPdf";
import {
  subscribeAuth,
  signInWithGoogle,
  reauthenticateWithGoogle,
  isBootstrappedAdmin,
  formatAuthError,
  signOutUser,
  ensureUserProfile,
  saveUserProfileDetails,
  saveUserPreferences,
  saveUserCompletedSteps,
  listUserInventory,
  createUserInventoryItem,
  updateUserInventoryItem,
  deleteUserInventoryItem,
  listUserAssessments,
  createUserAssessment,
  deleteUserAssessment,
  listUserChatHistory,
  createUserChatHistoryEntry,
  deleteUserChatHistoryEntry,
  listUserSessions,
  createUserSession,
  revokeUserSession,
  markSessionMfaVerified,
  listUserAlerts,
  createUserAlert,
  acknowledgeUserAlert,
  acknowledgeAllUserAlerts,
  listUserAuditLogs,
  createUserAuditLog,
  listOrgMembers,
  createOrgMember,
  updateOrgMember,
  deleteOrgMember,
  listOrgIncidents,
  createOrgIncident,
  updateOrgIncident,
  type CloudAssessment,
  type CloudChatHistoryEntry,
  type CloudSession,
  type CloudAlert,
  type CloudAuditLog,
  type CloudOrgMember,
  type CloudOrgIncident,
  type RiskLevel
} from "./firebase";
import { encryptFieldValue, decryptFieldValue, isEncryptedValue } from "./cryptoVault";
import { SecurityTools, type SecurityToolId } from "./SecurityTools";
import { SUPPORTED_LANGUAGES, type SupportedLanguage } from "./AiSecurityModules";
import { PWAInstallButton, OfflineIndicator } from "./PwaControls";
import {
  RiskTrendChart,
  ZeroTrustPanel,
  AlertsAndAuditPanel,
  AdminOrgDashboard,
  SecurityAnalyticsCharts,
  type ThreatAnalysisMetrics
} from "./AnalyticsAndAdmin";

type TabId = "Home" | "Vault" | "Tools" | "Scan" | "History" | "Ask AI" | "Profile" | "Admin";
type VaultFilter = "all" | "shared" | "review" | "private";
type HistorySubTab = "scans" | "chats";

type UserProfile = {
  name: string;
  email: string;
  workspace: string;
  goal: string;
  reviewReminders: boolean;
  weeklyScanNudge: boolean;
  strictSharingAlerts: boolean;
};

const defaultProfile: UserProfile = {
  name: "Demo User",
  email: "demo.user@example.com",
  workspace: "Personal workspace",
  goal: "Reduce unnecessary app data sharing",
  reviewReminders: true,
  weeklyScanNudge: true,
  strictSharingAlerts: false
};

function getInitials(name: string) {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "PS";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

function detectDeviceInfo() {
  if (typeof navigator === "undefined") {
    return { device: "Web Workspace", browser: "Browser" };
  }
  const ua = navigator.userAgent || "";
  const device = /iPhone|iPad|iPod/i.test(ua)
    ? "iOS Device"
    : /Android/i.test(ua)
      ? "Android Device"
      : /Mac OS X/i.test(ua)
        ? "macOS Workstation"
        : /Windows/i.test(ua)
          ? "Windows Workstation"
          : "Linux Workstation";
  const browser = /Edg\//i.test(ua)
    ? "Microsoft Edge"
    : /Chrome\//i.test(ua)
      ? "Google Chrome"
      : /Safari\//i.test(ua)
        ? "Safari"
        : /Firefox\//i.test(ua)
          ? "Firefox"
          : "Web Browser";
  return { device, browser };
}

type InventoryItem = {
  id: string;
  category: string;
  service: string;
  purpose: string;
  shared: boolean;
  protection: string;
  encrypted?: boolean;
  createdAt: string;
};

type Assessment = {
  id: string;
  score: number;
  level: string;
  inventoryCount?: number;
  createdAt: string;
  factors: { name: string; score: number; explanation: string }[];
  recommendations: string[];
};

type ChatMessage = {
  id: string;
  role: "user" | "assistant" | "error";
  text: string;
  language?: SupportedLanguage;
  sources?: { id: string; title: string; source: string; category: string; relevanceScore: number }[];
};

type SmartRecommendation = {
  id: string;
  severity: "Critical" | "High" | "Moderate" | "Low";
  title: string;
  action: string;
  impactPoints: number;
  reason?: string;
  targetTool?: "phishing_lab" | "tutor" | "url_scanner" | "password" | "incident" | "vault" | "audit";
};

type QuizHistoryItem = {
  topic: string;
  score: number;
  total: number;
  createdAt: string;
};

type SimulationStats = {
  completed: number;
  avgAccuracy: number;
};

type CopilotMode = "general" | "account_protection" | "privacy_settings" | "security_incident";

function getIllustrativeRiskBand(score: number): { label: string; tone: "low" | "moderate" | "high" | "critical" } {
  const s = Math.max(0, Math.min(100, Math.round(score)));
  if (s >= 81) return { label: "Critical risk", tone: "critical" };
  if (s >= 61) return { label: "High risk", tone: "high" };
  if (s >= 31) return { label: "Medium risk", tone: "moderate" };
  return { label: "Low risk", tone: "low" };
}

const initialInventory: InventoryItem[] = [
  { id: "demo-1", category: "Contact information", service: "Sample learning portal", purpose: "Account communication", shared: true, protection: "MFA enabled", createdAt: "2026-11-12" },
  { id: "demo-2", category: "Location preference", service: "Sample map app", purpose: "Local recommendations", shared: true, protection: "Permission review needed", createdAt: "2026-11-18" },
  { id: "demo-3", category: "Profile details", service: "Sample community forum", purpose: "Public profile", shared: false, protection: "Visibility limited", createdAt: "2026-11-22" }
];

const initialOrgMembers: CloudOrgMember[] = [
  { id: "org-1", name: "Priya Nair", email: "priya.nair@example.org", role: "Admin", department: "Security", mfaEnabled: true, riskScore: 18, status: "Active", createdAt: "2026-11-01T09:00:00.000Z" },
  { id: "org-2", name: "Daniel Park", email: "daniel.park@example.org", role: "Analyst", department: "Compliance", mfaEnabled: true, riskScore: 29, status: "Active", createdAt: "2026-11-10T10:30:00.000Z" },
  { id: "org-3", name: "Sara Kim", email: "sara.kim@example.org", role: "Member", department: "Operations", mfaEnabled: false, riskScore: 54, status: "Active", createdAt: "2026-11-19T14:15:00.000Z" }
];

const initialOrgIncidents: CloudOrgIncident[] = [
  { id: "inc-1", title: "Suspicious OAuth consent prompt reported", severity: "High", status: "Investigating", reportedBy: "Security Analyst", summary: "Investigating an unverified third-party app requesting read access to calendar metadata.", createdAt: "2026-12-01T11:20:00.000Z" }
];

const emptyForm = {
  category: "Contact information",
  service: "",
  purpose: "",
  shared: true,
  protection: "Not reviewed",
  encryptPurpose: false
};

const quickPrompts = [
  "How can I improve my online privacy?",
  "Explain multi-factor authentication simply.",
  "What should I check before sharing data with an app?",
  "How can I reduce location tracking on my phone?"
];

const needsReview = (protection: string) => /not reviewed|permission review needed/i.test(protection);

const riskTone = (level: string) =>
  level === "Critical" ? "critical" : level === "High" ? "high" : level === "Moderate" ? "moderate" : "low";

function formatShortDateTime(iso: string) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function categoryIcon(category: string) {
  switch (category) {
    case "Contact information": return <Mail size={18} />;
    case "Location preference": return <MapPin size={18} />;
    case "Profile details": return <UserCircle size={18} />;
    case "Purchase preference": return <ShoppingBag size={18} />;
    case "Device information": return <Smartphone size={18} />;
    default: return <Layers size={18} />;
  }
}

function readLocalJson<T>(key: string, fallback: T): T {
  if (typeof window === "undefined") return fallback;
  try {
    const saved = window.localStorage.getItem(key);
    return saved ? (JSON.parse(saved) as T) : fallback;
  } catch {
    return fallback;
  }
}

export default function App() {
  const [tab, setTab] = useState<TabId>(() => {
    if (typeof window === "undefined") return "Home";
    const q = new URLSearchParams(window.location.search).get("tab")?.toLowerCase();
    if (q === "vault") return "Vault";
    if (q === "tools") return "Tools";
    if (q === "assistant" || q === "ai") return "Ask AI";
    if (q === "scan") return "Scan";
    if (q === "history") return "History";
    if (q === "profile") return "Profile";
    return "Home";
  });
  const [activeTool, setActiveTool] = useState<SecurityToolId>("hub");
  const [historySubTab, setHistorySubTab] = useState<HistorySubTab>("scans");

  // Firebase Auth & Login Page state
  const [authUser, setAuthUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [guestMode, setGuestMode] = useState<boolean>(() =>
    readLocalJson<boolean>("ps_guest_mode", false)
  );
  const [showLoginPage, setShowLoginPage] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  const [inventory, setInventory] = useState<InventoryItem[]>(initialInventory);
  const [assessment, setAssessment] = useState<Assessment | null>(null);
  const [scanHistory, setScanHistory] = useState<CloudAssessment[]>(() =>
    readLocalJson<CloudAssessment[]>("ps_scan_history", [])
  );
  const [chatHistory, setChatHistory] = useState<CloudChatHistoryEntry[]>(() =>
    readLocalJson<CloudChatHistoryEntry[]>("ps_chat_history", [])
  );

  // Feature 8: In-memory AES-256-GCM Vault Encryption key (never persisted)
  const [vaultPassphrase, setVaultPassphrase] = useState<string | null>(null);
  const [vaultKeyInput, setVaultKeyInput] = useState("");
  const [decryptedPurposes, setDecryptedPurposes] = useState<Record<string, string>>({});

  // Feature 6: Zero-Trust Sessions & MFA
  const [currentSessionId] = useState<string>(() => {
    if (typeof window === "undefined") return "sess-ssr";
    try {
      const existing = window.sessionStorage.getItem("ps_session_id");
      if (existing) return existing;
      const next = `sess-${crypto.randomUUID().slice(0, 12)}`;
      window.sessionStorage.setItem("ps_session_id", next);
      return next;
    } catch {
      return `sess-${Math.random().toString(36).slice(2, 10)}`;
    }
  });
  const [mfaVerified, setMfaVerified] = useState(false);
  const [sessions, setSessions] = useState<CloudSession[]>(() => {
    const info = detectDeviceInfo();
    return readLocalJson<CloudSession[]>("ps_sessions", [
      {
        id: "sess-initial",
        device: info.device,
        browser: info.browser,
        status: "active",
        mfaVerified: false,
        createdAt: new Date().toISOString()
      }
    ]);
  });

  // Feature 10 & 13: Real-Time Alerts & Security Audit Logs
  const [riskThreshold, setRiskThreshold] = useState<number>(() =>
    readLocalJson<number>("ps_risk_threshold", 65)
  );
  const [alerts, setAlerts] = useState<CloudAlert[]>(() =>
    readLocalJson<CloudAlert[]>("ps_security_alerts", [])
  );
  const [auditLogs, setAuditLogs] = useState<CloudAuditLog[]>(() =>
    readLocalJson<CloudAuditLog[]>("ps_audit_logs", [])
  );

  // Feature 15: Admin & Organization Security Dashboard
  const [orgMembers, setOrgMembers] = useState<CloudOrgMember[]>(() =>
    readLocalJson<CloudOrgMember[]>("ps_org_members", initialOrgMembers)
  );
  const [orgIncidents, setOrgIncidents] = useState<CloudOrgIncident[]>(() =>
    readLocalJson<CloudOrgIncident[]>("ps_org_incidents", initialOrgIncidents)
  );
  const isAdmin = isBootstrappedAdmin(authUser);

  const [vaultFilter, setVaultFilter] = useState<VaultFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [completedSteps, setCompletedSteps] = useState<string[]>(() =>
    readLocalJson<string[]>("ps_completed_steps", [])
  );

  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: "welcome",
      role: "assistant",
      text: "Hi! Ask me anything about app permissions, multi-factor authentication, phishing, or safer data habits — by typing or using the voice mic. Choose your language above anytime."
    }
  ]);
  const [chatInput, setChatInput] = useState("");
  const [chatBusy, setChatBusy] = useState(false);
  const chatEndRef = useRef<HTMLDivElement | null>(null);

  // Feature 12 & 15: Multilingual & Voice-Based AI Privacy Assistant
  const [language, setLanguage] = useState<SupportedLanguage>(() =>
    readLocalJson<SupportedLanguage>("ps_language", "English")
  );
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    const saved = readLocalJson<string>("ps_theme", "dark");
    return saved === "light" ? "light" : "dark";
  });
  const [dashboardCategory, setDashboardCategory] = useState<"all" | "protection" | "ai" | "governance">("all");
  const [voiceListening, setVoiceListening] = useState(false);
  const [voiceTranscribing, setVoiceTranscribing] = useState(false);
  const [autoSpeak, setAutoSpeak] = useState<boolean>(() =>
    readLocalJson<boolean>("ps_auto_speak", false)
  );
  const [speakingMsgId, setSpeakingMsgId] = useState<string | null>(null);
  const [ttsLoadingMsgId, setTtsLoadingMsgId] = useState<string | null>(null);
  const recognitionRef = useRef<{ stop: () => void } | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const recordChunksRef = useRef<Blob[]>([]);
  const recordTimeoutRef = useRef<number | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const audioSourceRef = useRef<AudioBufferSourceNode | null>(null);
  const ttsClientCacheRef = useRef<Map<string, Uint8Array>>(new Map());
  const ttsRequestSeqRef = useRef(0);

  // Feature 8 & D: Personalized Cybersecurity Recommendations + Quiz/Simulation tracking
  const [smartRecs, setSmartRecs] = useState<SmartRecommendation[]>([]);
  const [translatedRecs, setTranslatedRecs] = useState<{ language: string; items: string[] } | null>(null);
  const [translatingRecs, setTranslatingRecs] = useState(false);
  const [quizHistory, setQuizHistory] = useState<QuizHistoryItem[]>(() =>
    readLocalJson<QuizHistoryItem[]>("ps_quiz_history", [])
  );
  const [simulationStats, setSimulationStats] = useState<SimulationStats>(() =>
    readLocalJson<SimulationStats>("ps_sim_stats", { completed: 0, avgAccuracy: 0 })
  );
  const [copilotMode, setCopilotMode] = useState<CopilotMode>("general");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [threatMetrics, setThreatMetrics] = useState<ThreatAnalysisMetrics>(() =>
    readLocalJson<ThreatAnalysisMetrics>("ps_threat_metrics", {
      messagesScanned: 0,
      urlsScanned: 0,
      highRiskFlagged: 0,
      breachChecks: 0,
      ragQueries: 0
    })
  );
  const [systemCapabilities, setSystemCapabilities] = useState<{
    geminiConfigured: boolean;
    hibpConfigured: boolean;
    rateLimitEnabled: boolean;
    ragArticlesCount: number;
    supportedLanguagesCount: number;
  } | null>(null);

  useEffect(() => {
    fetch("/api/system/capabilities")
      .then(r => (r.ok ? r.json() : null))
      .then(data => {
        if (data && typeof data.geminiConfigured === "boolean") {
          setSystemCapabilities(data);
        }
      })
      .catch(() => {
        /* Offline mode */
      });
  }, []);

  function handleTrackToolMetric(metric: keyof ThreatAnalysisMetrics) {
    setThreatMetrics(prev => {
      const next = { ...prev, [metric]: prev[metric] + 1 };
      try {
        window.localStorage.setItem("ps_threat_metrics", JSON.stringify(next));
      } catch {
        /* Ignore storage errors */
      }
      return next;
    });
  }

  const [scanBusy, setScanBusy] = useState(false);
  const [savingItem, setSavingItem] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const [sheetOpen, setSheetOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [alertsSheetOpen, setAlertsSheetOpen] = useState(false);
  const [profileSheetOpen, setProfileSheetOpen] = useState(false);
  const [form, setForm] = useState(emptyForm);

  const [profile, setProfile] = useState<UserProfile>(() => {
    const saved = readLocalJson<Partial<UserProfile>>("ps_user_profile", {});
    return { ...defaultProfile, ...saved };
  });
  const [profileDraft, setProfileDraft] = useState<UserProfile>(profile);

  const latestRisk = assessment?.score ?? scanHistory[0]?.score ?? 38;
  const privacyHealth = Math.max(0, Math.min(100, 100 - latestRisk));
  const latestLevel = assessment?.level ?? scanHistory[0]?.level ?? "Moderate";

  // Decrypt field-level AES-256-GCM records in memory whenever vault is unlocked
  useEffect(() => {
    let active = true;
    if (!vaultPassphrase) {
      setDecryptedPurposes({});
      return;
    }
    const encryptedItems = inventory.filter(item => isEncryptedValue(item.purpose));
    if (encryptedItems.length === 0) {
      setDecryptedPurposes({});
      return;
    }
    Promise.all(
      encryptedItems.map(async item => {
        try {
          const plain = await decryptFieldValue(item.purpose, vaultPassphrase);
          return [item.id, plain] as const;
        } catch {
          return [item.id, "Unable to decrypt with current passphrase"] as const;
        }
      })
    ).then(entries => {
      if (!active) return;
      setDecryptedPurposes(Object.fromEntries(entries));
    });
    return () => {
      active = false;
    };
  }, [vaultPassphrase, inventory]);

  // Subscribe to Firebase Auth
  useEffect(() => {
    const unsubscribe = subscribeAuth(user => {
      setAuthUser(user);
      setAuthReady(true);
      if (user) {
        setShowLoginPage(false);
        setLoginError(null);
      }
    });
    return unsubscribe;
  }, []);

  // Load either Firestore user data (signed in) or demo/local data (signed out)
  useEffect(() => {
    if (!authReady) return;
    let cancelled = false;

    async function loadWorkspace() {
      if (authUser) {
        try {
          const cloudProfile = await ensureUserProfile(authUser, {
            ...profile,
            name: authUser.displayName || profile.name,
            email: authUser.email || profile.email,
            completedSteps
          });
          if (cancelled) return;
          setProfile({
            name: cloudProfile.name,
            email: cloudProfile.email,
            workspace: cloudProfile.workspace,
            goal: cloudProfile.goal,
            reviewReminders: cloudProfile.reviewReminders,
            weeklyScanNudge: cloudProfile.weeklyScanNudge,
            strictSharingAlerts: cloudProfile.strictSharingAlerts
          });
          setCompletedSteps(cloudProfile.completedSteps);

          const [cloudInv, cloudScans, cloudChats, cloudSessions, cloudAlerts, cloudLogs] = await Promise.all([
            listUserInventory(authUser.uid),
            listUserAssessments(authUser.uid),
            listUserChatHistory(authUser.uid),
            listUserSessions(authUser.uid),
            listUserAlerts(authUser.uid),
            listUserAuditLogs(authUser.uid)
          ]);
          if (cancelled) return;
          setInventory(cloudInv);
          setScanHistory(cloudScans);
          setAssessment(cloudScans[0] ?? null);
          setChatHistory(cloudChats);
          setAlerts(cloudAlerts);
          setAuditLogs(cloudLogs);

          // Register current device session if not present yet
          const existingCurrent = cloudSessions.find(s => s.id === currentSessionId);
          if (existingCurrent) {
            setSessions(cloudSessions);
            setMfaVerified(existingCurrent.mfaVerified);
          } else {
            const info = detectDeviceInfo();
            try {
              const createdSession = await createUserSession(authUser.uid, {
                id: currentSessionId,
                device: info.device,
                browser: info.browser,
                mfaVerified: false
              });
              if (!cancelled) {
                setSessions([createdSession, ...cloudSessions]);
                setMfaVerified(false);
              }
            } catch {
              if (!cancelled) setSessions(cloudSessions);
            }
          }

          // Load Organization Admin collections if bootstrapped admin
          if (isBootstrappedAdmin(authUser)) {
            try {
              const [membersData, incidentsData] = await Promise.all([
                listOrgMembers(),
                listOrgIncidents()
              ]);
              if (!cancelled) {
                setOrgMembers(membersData.length > 0 ? membersData : initialOrgMembers);
                setOrgIncidents(incidentsData.length > 0 ? incidentsData : initialOrgIncidents);
              }
            } catch {
              /* Fallback to default preview data if org collections are empty. */
            }
          }
        } catch (err) {
          if (!cancelled) {
            setErrorMessage(
              err instanceof Error && err.message.includes("permission")
                ? "Could not sync your private workspace. Please sign in again."
                : "Could not load your saved account history right now."
            );
          }
        }
        return;
      }

      // Guest / demo mode
      try {
        const [invRes, assessRes] = await Promise.all([
          fetch("/api/inventory"),
          fetch("/api/assessments/latest")
        ]);
        if (cancelled) return;
        if (invRes.ok) {
          const data = await invRes.json();
          if (Array.isArray(data.items)) setInventory(data.items);
        }
        if (assessRes.ok) {
          const data = await assessRes.json();
          if (data.assessment) setAssessment(data.assessment);
        }
      } catch {
        /* Demo data remains available offline. */
      }
      if (!cancelled) {
        setScanHistory(readLocalJson<CloudAssessment[]>("ps_scan_history", []));
        setChatHistory(readLocalJson<CloudChatHistoryEntry[]>("ps_chat_history", []));
        setAlerts(readLocalJson<CloudAlert[]>("ps_security_alerts", []));
        setAuditLogs(readLocalJson<CloudAuditLog[]>("ps_audit_logs", []));
        const info = detectDeviceInfo();
        setSessions(prev =>
          prev.some(s => s.id === currentSessionId)
            ? prev
            : [
                {
                  id: currentSessionId,
                  device: info.device,
                  browser: info.browser,
                  status: "active",
                  mfaVerified: false,
                  createdAt: new Date().toISOString()
                },
                ...prev.filter(s => s.id !== "sess-initial")
              ]
        );
      }
    }

    loadWorkspace();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authReady, authUser?.uid]);

  // Persist guest preferences & history in localStorage
  useEffect(() => {
    if (typeof window === "undefined" || authUser) return;
    try {
      window.localStorage.setItem("ps_completed_steps", JSON.stringify(completedSteps));
    } catch {
      /* Ignore storage quota errors. */
    }
  }, [completedSteps, authUser]);

  useEffect(() => {
    if (typeof window === "undefined" || authUser) return;
    try {
      window.localStorage.setItem("ps_user_profile", JSON.stringify(profile));
    } catch {
      /* Ignore storage quota errors. */
    }
  }, [profile, authUser]);

  useEffect(() => {
    if (typeof window === "undefined" || authUser) return;
    try {
      window.localStorage.setItem("ps_scan_history", JSON.stringify(scanHistory.slice(0, 30)));
    } catch {
      /* Ignore storage quota errors. */
    }
  }, [scanHistory, authUser]);

  useEffect(() => {
    if (typeof window === "undefined" || authUser) return;
    try {
      window.localStorage.setItem("ps_chat_history", JSON.stringify(chatHistory.slice(0, 40)));
    } catch {
      /* Ignore storage quota errors. */
    }
  }, [chatHistory, authUser]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    try {
      window.localStorage.setItem("ps_risk_threshold", JSON.stringify(riskThreshold));
    } catch {
      /* Ignore storage errors. */
    }
  }, [riskThreshold]);

  useEffect(() => {
    if (typeof window === "undefined" || authUser) return;
    try {
      window.localStorage.setItem("ps_security_alerts", JSON.stringify(alerts.slice(0, 30)));
      window.localStorage.setItem("ps_audit_logs", JSON.stringify(auditLogs.slice(0, 50)));
      window.localStorage.setItem("ps_sessions", JSON.stringify(sessions.slice(0, 20)));
      window.localStorage.setItem("ps_org_members", JSON.stringify(orgMembers.slice(0, 40)));
      window.localStorage.setItem("ps_org_incidents", JSON.stringify(orgIncidents.slice(0, 40)));
    } catch {
      /* Ignore storage quota errors. */
    }
  }, [alerts, auditLogs, sessions, orgMembers, orgIncidents, authUser]);

  useEffect(() => {
    if (typeof window !== "undefined") {
      window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
    }
    if (tab === "Ask AI") {
      chatEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [tab]);

  useEffect(() => {
    if (tab === "Ask AI") {
      chatEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, tab]);

  // Persist language, theme & voice preferences
  useEffect(() => {
    if (typeof window === "undefined") return;
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem("ps_language", JSON.stringify(language));
      window.localStorage.setItem("ps_auto_speak", JSON.stringify(autoSpeak));
      window.localStorage.setItem("ps_theme", JSON.stringify(theme));
    } catch {
      /* Ignore storage quota errors. */
    }
  }, [language, autoSpeak, theme]);

  // Clear translated recommendations when language changes
  useEffect(() => {
    setTranslatedRecs(null);
  }, [language]);

  // Stop speech synthesis & voice recognition on unmount
  useEffect(() => {
    return () => {
      try {
        recognitionRef.current?.stop();
      } catch {
        /* Ignore cleanup error. */
      }
      if (typeof window !== "undefined" && "speechSynthesis" in window) {
        window.speechSynthesis.cancel();
      }
    };
  }, []);

  // Load Personalized Cybersecurity Recommendations whenever inventory, quiz results, simulation stats, or completed privacy checks change
  useEffect(() => {
    let active = true;
    const fallbackRecs: SmartRecommendation[] = [
      {
        id: "rec-mfa",
        severity: "High",
        title: "Enable authenticator-based MFA on primary accounts",
        action: "Protects email, banking, and cloud accounts against credential reuse and phishing.",
        impactPoints: 14,
        reason: "Account protection baseline",
        targetTool: "password"
      },
      {
        id: "rec-sim",
        severity: "Moderate",
        title: "Practice red-flag spotting in the AI Phishing Simulation Lab",
        action: "Run safe fictional SMS, Email, and WhatsApp drills to sharpen scam detection.",
        impactPoints: 10,
        reason: "Interactive awareness training",
        targetTool: "phishing_lab"
      },
      {
        id: "rec-public",
        severity: "Low",
        title: "Audit public profile visibility and third-party OAuth apps",
        action: "Removes outdated connected services and shrinks your digital footprint.",
        impactPoints: 7,
        reason: "Ongoing privacy hygiene",
        targetTool: "audit"
      }
    ];
    fetch("/api/recommendations/smart", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        inventory,
        completedSteps,
        totalChecklistSteps: Math.max(4, assessment?.recommendations?.length ?? 4),
        quizHistory: quizHistory.slice(0, 10),
        simulationStats
      })
    })
      .then(r => (r.ok ? r.json() : null))
      .then(data => {
        if (!active) return;
        if (data && Array.isArray(data.recommendations) && data.recommendations.length > 0) {
          setSmartRecs(data.recommendations);
        } else {
          setSmartRecs(fallbackRecs);
        }
      })
      .catch(() => {
        if (active) setSmartRecs(fallbackRecs);
      });
    return () => {
      active = false;
    };
  }, [inventory, completedSteps, quizHistory, simulationStats, assessment?.recommendations?.length]);

  function handleQuizCompleted(result: { topic: string; score: number; total: number }) {
    const entry: QuizHistoryItem = {
      topic: result.topic,
      score: result.score,
      total: result.total,
      createdAt: new Date().toISOString()
    };
    setQuizHistory(prev => {
      const next = [entry, ...prev].slice(0, 15);
      try {
        window.localStorage.setItem("ps_quiz_history", JSON.stringify(next));
      } catch {
        /* Ignore storage quota errors. */
      }
      return next;
    });
    recordAudit("Cyber Quiz Completed", "Learning", `${result.topic}: ${result.score}/${result.total}`, "success");
    showToast("Quiz saved — personalized recommendations updated");
  }

  function handleSimulationCompleted(accuracy: number) {
    setSimulationStats(prev => {
      const nextCompleted = prev.completed + 1;
      const nextAvg = Math.round(((prev.avgAccuracy * prev.completed) + accuracy) / nextCompleted);
      const next = { completed: nextCompleted, avgAccuracy: nextAvg };
      try {
        window.localStorage.setItem("ps_sim_stats", JSON.stringify(next));
      } catch {
        /* Ignore storage quota errors. */
      }
      return next;
    });
  }

  function openRecommendationTarget(target?: SmartRecommendation["targetTool"]) {
    if (target === "phishing_lab") {
      setActiveTool("phishing_lab");
      setTab("Tools");
    } else if (target === "tutor") {
      setActiveTool("tutor");
      setTab("Tools");
    } else if (target === "url_scanner") {
      setActiveTool("url_scanner");
      setTab("Tools");
    } else if (target === "password") {
      setActiveTool("password");
      setTab("Tools");
    } else if (target === "incident") {
      setActiveTool("incident");
      setTab("Tools");
    } else if (target === "vault") {
      setTab("Vault");
    } else {
      const el = document.getElementById("privacy-audit-card");
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
      } else {
        setTab("Scan");
      }
    }
  }

  function showToast(msg: string) {
    setToastMessage(msg);
    window.setTimeout(() => {
      setToastMessage(prev => (prev === msg ? null : prev));
    }, 2600);
  }

  async function recordAudit(
    action: string,
    category: string,
    detail: string,
    status: "success" | "warning" | "blocked" = "success"
  ) {
    const info = detectDeviceInfo();
    const deviceLabel = `${info.device} · ${info.browser}`;
    if (authUser) {
      try {
        const saved = await createUserAuditLog(authUser.uid, {
          action,
          category,
          detail,
          device: deviceLabel,
          status
        });
        setAuditLogs(prev => [saved, ...prev].slice(0, 50));
        return;
      } catch {
        /* Fall back to local state if offline. */
      }
    }
    const localLog: CloudAuditLog = {
      id: crypto.randomUUID(),
      action,
      category,
      detail,
      device: deviceLabel,
      status,
      createdAt: new Date().toISOString()
    };
    setAuditLogs(prev => [localLog, ...prev].slice(0, 50));
  }

  async function emitAlert(severity: RiskLevel, category: string, title: string, detail: string) {
    // Avoid piling up duplicate open alerts for the same category & title
    const alreadyOpen = alerts.some(
      a => !a.acknowledged && a.category === category && a.title === title
    );
    if (alreadyOpen) {
      return;
    }
    if (authUser) {
      try {
        const saved = await createUserAlert(authUser.uid, { severity, category, title, detail });
        setAlerts(prev => [saved, ...prev].slice(0, 30));
        return;
      } catch {
        /* Fall back to local state if offline. */
      }
    }
    const localAlert: CloudAlert = {
      id: crypto.randomUUID(),
      severity,
      category,
      title,
      detail,
      acknowledged: false,
      createdAt: new Date().toISOString()
    };
    setAlerts(prev => [localAlert, ...prev].slice(0, 30));
  }

  async function handleAcknowledgeAlert(id: string) {
    setAlerts(prev => prev.map(a => (a.id === id ? { ...a, acknowledged: true } : a)));
    if (authUser) {
      try {
        await acknowledgeUserAlert(authUser.uid, id);
      } catch {
        /* Ignore sync errors. */
      }
    }
    recordAudit("Alert Acknowledged", "Alerts", `Acknowledged alert ${id.slice(0, 8)}`, "success");
    showToast("Security alert acknowledged");
  }

  async function handleAcknowledgeAllAlerts() {
    const idsToClear = alerts.filter(a => !a.acknowledged).map(a => a.id);
    if (idsToClear.length === 0) return;
    setAlerts(prev => prev.map(a => ({ ...a, acknowledged: true })));
    if (authUser) {
      try {
        await acknowledgeAllUserAlerts(authUser.uid, idsToClear);
      } catch {
        /* Ignore sync errors. */
      }
    }
    recordAudit(
      "All Alerts Dismissed",
      "Alerts",
      `Dismissed ${idsToClear.length} open security alert(s)`,
      "success"
    );
    showToast(`Dismissed ${idsToClear.length} security alert${idsToClear.length === 1 ? "" : "s"}`);
  }

  async function handleVerifyMfa(code: string) {
    if (!/^\d{6}$/.test(code)) return;
    setMfaVerified(true);
    setSessions(prev => prev.map(s => (s.id === currentSessionId ? { ...s, mfaVerified: true } : s)));
    if (authUser) {
      try {
        await markSessionMfaVerified(authUser.uid, currentSessionId);
      } catch {
        /* Local state stays updated. */
      }
    }
    recordAudit("MFA Verified", "Zero-Trust", "Current session verified with 6-digit MFA code", "success");
    showToast("Session MFA verified");
  }

  async function handleStepUpReauth() {
    setErrorMessage(null);
    if (authUser) {
      try {
        await reauthenticateWithGoogle();
        recordAudit("Step-Up Re-Authentication", "Zero-Trust", "Google re-authentication completed", "success");
        showToast("Identity re-verified with Google");
      } catch (err) {
        const msg = formatAuthError(err);
        setErrorMessage(msg);
        recordAudit("Step-Up Re-Authentication", "Zero-Trust", "Re-authentication cancelled or failed", "warning");
      }
    } else {
      recordAudit("Step-Up Verification", "Zero-Trust", "Guest workspace session re-verified", "success");
      showToast("Guest session verified");
    }
  }

  async function handleRevokeSession(sessionId: string) {
    setSessions(prev => prev.map(s => (s.id === sessionId ? { ...s, status: "revoked" } : s)));
    if (authUser) {
      try {
        await revokeUserSession(authUser.uid, sessionId);
      } catch {
        /* Ignore sync error. */
      }
    }
    recordAudit("Session Revoked", "Zero-Trust", `Revoked session ${sessionId.slice(0, 10)}`, "warning");
    showToast("Device session revoked");
  }

  function handleUnlockVault(e: React.FormEvent) {
    e.preventDefault();
    const cleaned = vaultKeyInput.trim();
    if (cleaned.length < 6) {
      setErrorMessage("Enter a vault encryption passphrase with at least 6 characters.");
      return;
    }
    setVaultPassphrase(cleaned);
    setVaultKeyInput("");
    setErrorMessage(null);
    recordAudit("Vault Key Unlocked", "Encryption", "AES-256-GCM field decryption unlocked in memory", "success");
    showToast("Vault encryption unlocked (memory only)");
  }

  function handleLockVault() {
    setVaultPassphrase(null);
    setDecryptedPurposes({});
    recordAudit("Vault Key Locked", "Encryption", "In-memory AES-256-GCM key wiped", "success");
    showToast("Vault encryption locked");
  }

  async function handleGoogleLogin() {
    setAuthBusy(true);
    setLoginError(null);
    setErrorMessage(null);
    try {
      const cred = await signInWithGoogle();
      setAuthUser(cred.user);
      setShowLoginPage(false);
      setGuestMode(false);
      if (typeof window !== "undefined") {
        try {
          window.localStorage.removeItem("ps_guest_mode");
        } catch {
          /* Ignore storage errors. */
        }
      }
      const info = detectDeviceInfo();
      try {
        await createUserAuditLog(cred.user.uid, {
          action: "Google Sign-In",
          category: "Authentication",
          detail: `Signed in as ${cred.user.email || "Google user"}`,
          device: `${info.device} · ${info.browser}`,
          status: "success"
        });
      } catch {
        /* Non-blocking audit log. */
      }
      showToast("Signed in with Google");
    } catch (err) {
      const friendly = formatAuthError(err);
      setLoginError(friendly);
      if (!showLoginPage && guestMode) {
        setErrorMessage(friendly);
      }
    } finally {
      setAuthBusy(false);
    }
  }

  function handleContinueAsGuest() {
    setGuestMode(true);
    setShowLoginPage(false);
    setLoginError(null);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.setItem("ps_guest_mode", "true");
      } catch {
        /* Ignore storage errors. */
      }
    }
    recordAudit("Guest Workspace Entered", "Authentication", "Started local guest workspace session", "success");
    showToast("Continuing in Guest mode");
  }

  function openLoginPage() {
    setLoginError(null);
    setShowLoginPage(true);
  }

  async function handleSignOut() {
    setAuthBusy(true);
    setErrorMessage(null);
    try {
      if (authUser) {
        const info = detectDeviceInfo();
        try {
          await createUserAuditLog(authUser.uid, {
            action: "Sign Out",
            category: "Authentication",
            detail: "Signed out of Google account and wiped in-memory vault key",
            device: `${info.device} · ${info.browser}`,
            status: "success"
          });
        } catch {
          /* Non-blocking audit log. */
        }
      }
      setVaultPassphrase(null);
      setDecryptedPurposes({});
      await signOutUser();
      setGuestMode(false);
      if (typeof window !== "undefined") {
        try {
          window.localStorage.removeItem("ps_guest_mode");
        } catch {
          /* Ignore storage errors. */
        }
      }
      setProfile({ ...defaultProfile, ...readLocalJson<Partial<UserProfile>>("ps_user_profile", {}) });
      setShowLoginPage(true);
      showToast("Signed out");
    } catch {
      setErrorMessage("Could not sign out right now.");
    } finally {
      setAuthBusy(false);
    }
  }

  async function runAssessment() {
    setScanBusy(true);
    setErrorMessage(null);
    try {
      const r = await fetch("/api/assessments", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ inventory })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Assessment failed");

      const nextAssessment: CloudAssessment = {
        id: data.assessment.id,
        score: data.assessment.score,
        level: data.assessment.level,
        inventoryCount: inventory.length,
        createdAt: data.assessment.createdAt,
        factors: data.assessment.factors,
        recommendations: data.assessment.recommendations
      };

      if (authUser) {
        const saved = await createUserAssessment(authUser.uid, nextAssessment);
        setAssessment(saved);
        setScanHistory(prev => [saved, ...prev].slice(0, 30));
      } else {
        setAssessment(nextAssessment);
        setScanHistory(prev => [nextAssessment, ...prev].slice(0, 30));
      }

      recordAudit("Privacy Risk Scan", "Scanner", `Score ${nextAssessment.score}/100 (${nextAssessment.level}) across ${inventory.length} record(s)`, "success");
      if (nextAssessment.score >= riskThreshold) {
        emitAlert(
          nextAssessment.level,
          "Risk Threshold",
          `Privacy risk reached ${nextAssessment.score}/100`,
          `Your scan crossed your alert threshold of ${riskThreshold}/100. Review shared apps and protection gaps.`
        );
      }

      setTab("Scan");
      showToast("Privacy scan saved to history");
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : "Could not run privacy scan");
    } finally {
      setScanBusy(false);
    }
  }

  function openAddSheet() {
    setEditingId(null);
    setForm({ ...emptyForm, encryptPurpose: Boolean(vaultPassphrase) });
    setErrorMessage(null);
    setSheetOpen(true);
  }

  function openEditSheet(item: InventoryItem) {
    const encrypted = Boolean(item.encrypted || isEncryptedValue(item.purpose));
    if (encrypted && !vaultPassphrase) {
      setErrorMessage("Unlock your AES-256-GCM Vault passphrase in the Vault tab to inspect or edit this encrypted record.");
      setTab("Vault");
      return;
    }
    setEditingId(item.id);
    setForm({
      category: item.category,
      service: item.service,
      purpose: encrypted ? (decryptedPurposes[item.id] ?? item.purpose) : item.purpose,
      shared: item.shared,
      protection: item.protection,
      encryptPurpose: encrypted
    });
    setErrorMessage(null);
    setAlertsSheetOpen(false);
    setSheetOpen(true);
  }

  async function saveItem(e: React.FormEvent) {
    e.preventDefault();
    setSavingItem(true);
    setErrorMessage(null);
    try {
      let purposeToStore = form.purpose;
      let isEncrypted = false;
      if (form.encryptPurpose) {
        if (!vaultPassphrase) {
          throw new Error("Unlock your AES-256-GCM passphrase in the Vault bar first to encrypt this field.");
        }
        purposeToStore = await encryptFieldValue(form.purpose, vaultPassphrase);
        isEncrypted = true;
      }

      const payload = {
        category: form.category,
        service: form.service,
        purpose: purposeToStore,
        shared: form.shared,
        protection: form.protection,
        encrypted: isEncrypted
      };

      if (authUser) {
        if (editingId) {
          await updateUserInventoryItem(authUser.uid, editingId, payload);
          setInventory(prev =>
            prev.map(x => (x.id === editingId ? { ...x, ...payload } : x))
          );
          recordAudit("Vault Record Updated", "Vault", `Updated ${payload.service}${isEncrypted ? " (AES-256-GCM encrypted)" : ""}`, "success");
          showToast("Record updated");
        } else {
          const created = await createUserInventoryItem(authUser.uid, {
            ...payload,
            id: crypto.randomUUID(),
            createdAt: new Date().toISOString().slice(0, 10)
          });
          setInventory(prev => [created, ...prev]);
          recordAudit("Vault Record Added", "Vault", `Added ${payload.service}${isEncrypted ? " (AES-256-GCM encrypted)" : ""}`, "success");
          showToast(isEncrypted ? "Encrypted record saved to Vault" : "Record saved to your Vault");
        }
      } else {
        if (editingId) {
          const r = await fetch(`/api/inventory/${encodeURIComponent(editingId)}`, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
          });
          const data = await r.json();
          if (!r.ok) throw new Error(data.error || "Could not update record");
          setInventory(prev => prev.map(x => (x.id === editingId ? { ...data.item, encrypted: isEncrypted } : x)));
          recordAudit("Vault Record Updated", "Vault", `Updated ${payload.service}`, "success");
          showToast("Record updated");
        } else {
          const item = { ...payload, id: crypto.randomUUID(), createdAt: new Date().toISOString().slice(0, 10) };
          const r = await fetch("/api/inventory", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(item)
          });
          const data = await r.json();
          if (!r.ok) throw new Error(data.error || "Could not save record");
          setInventory(prev => [{ ...data.item, encrypted: isEncrypted }, ...prev]);
          recordAudit("Vault Record Added", "Vault", `Added ${payload.service}${isEncrypted ? " (AES-256-GCM)" : ""}`, "success");
          showToast(isEncrypted ? "Encrypted record added to Vault" : "Record added to Vault");
        }
      }
      setSheetOpen(false);
      setEditingId(null);
      setForm(emptyForm);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to save record");
    } finally {
      setSavingItem(false);
    }
  }

  async function deleteItem(id: string) {
    setErrorMessage(null);
    const target = inventory.find(x => x.id === id);
    try {
      if (authUser) {
        await deleteUserInventoryItem(authUser.uid, id);
      } else {
        const r = await fetch(`/api/inventory/${encodeURIComponent(id)}`, { method: "DELETE" });
        const data = await r.json();
        if (!r.ok) throw new Error(data.error || "Could not delete record");
      }
      setInventory(prev => prev.filter(x => x.id !== id));
      setDecryptedPurposes(prev => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      if (editingId === id) {
        setSheetOpen(false);
        setEditingId(null);
      }
      recordAudit("Secure Vault Deletion", "Vault", `Permanently deleted ${target?.service || "record"}`, "warning");
      showToast("Record securely deleted");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete record");
    }
  }

  /* ---- Feature 15: Organization Admin CRUD handlers ---- */
  async function handleAddOrgMember(member: Omit<CloudOrgMember, "id" | "createdAt">) {
    setErrorMessage(null);
    try {
      if (isAdmin) {
        const created = await createOrgMember(member);
        setOrgMembers(prev => [created, ...prev]);
      } else {
        const created: CloudOrgMember = {
          ...member,
          id: crypto.randomUUID(),
          createdAt: new Date().toISOString()
        };
        setOrgMembers(prev => [created, ...prev]);
      }
      recordAudit("Org Member Added", "Admin", `Added ${member.name} (${member.role})`, "success");
      showToast(`Added ${member.name}`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not add organization member.");
    }
  }

  async function handleToggleOrgMemberRole(member: CloudOrgMember) {
    setErrorMessage(null);
    const nextRole: CloudOrgMember["role"] =
      member.role === "Member" ? "Analyst" : member.role === "Analyst" ? "Admin" : "Member";
    try {
      if (isAdmin) {
        await updateOrgMember(
          member.id,
          {
            role: nextRole,
            department: member.department,
            mfaEnabled: member.mfaEnabled,
            riskScore: member.riskScore,
            status: member.status
          },
          { name: member.name, email: member.email }
        );
      }
      setOrgMembers(prev => prev.map(m => (m.id === member.id ? { ...m, role: nextRole } : m)));
      recordAudit("Org Role Changed", "Admin", `Changed ${member.name} role to ${nextRole}`, "warning");
      showToast(`${member.name} is now ${nextRole}`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not update member role.");
    }
  }

  async function handleToggleOrgMemberStatus(member: CloudOrgMember) {
    setErrorMessage(null);
    const nextStatus: CloudOrgMember["status"] = member.status === "Active" ? "Suspended" : "Active";
    try {
      if (isAdmin) {
        await updateOrgMember(
          member.id,
          {
            role: member.role,
            department: member.department,
            mfaEnabled: member.mfaEnabled,
            riskScore: member.riskScore,
            status: nextStatus
          },
          { name: member.name, email: member.email }
        );
      }
      setOrgMembers(prev => prev.map(m => (m.id === member.id ? { ...m, status: nextStatus } : m)));
      recordAudit("Org Member Status", "Admin", `${member.name} marked ${nextStatus}`, "warning");
      showToast(`${member.name} ${nextStatus.toLowerCase()}`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not update member status.");
    }
  }

  async function handleDeleteOrgMember(id: string) {
    setErrorMessage(null);
    try {
      if (isAdmin) {
        await deleteOrgMember(id);
      }
      setOrgMembers(prev => prev.filter(m => m.id !== id));
      recordAudit("Org Member Removed", "Admin", `Removed member ${id.slice(0, 8)}`, "warning");
      showToast("Member removed");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not remove member.");
    }
  }

  async function handleAddOrgIncident(incident: Omit<CloudOrgIncident, "id" | "createdAt">) {
    setErrorMessage(null);
    try {
      if (isAdmin) {
        const created = await createOrgIncident(incident);
        setOrgIncidents(prev => [created, ...prev]);
      } else {
        const created: CloudOrgIncident = {
          ...incident,
          id: crypto.randomUUID(),
          createdAt: new Date().toISOString()
        };
        setOrgIncidents(prev => [created, ...prev]);
      }
      recordAudit("Incident Logged", "Admin", `${incident.severity}: ${incident.title}`, "warning");
      showToast("Security incident logged");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not log security incident.");
    }
  }

  async function handleAdvanceOrgIncidentStatus(incident: CloudOrgIncident) {
    setErrorMessage(null);
    const nextStatus: CloudOrgIncident["status"] =
      incident.status === "Open" ? "Investigating" : "Resolved";
    try {
      if (isAdmin) {
        await updateOrgIncident(
          incident.id,
          {
            severity: incident.severity,
            status: nextStatus,
            summary: incident.summary
          },
          { title: incident.title, reportedBy: incident.reportedBy }
        );
      }
      setOrgIncidents(prev => prev.map(i => (i.id === incident.id ? { ...i, status: nextStatus } : i)));
      recordAudit("Incident Updated", "Admin", `${incident.title} → ${nextStatus}`, "success");
      showToast(`Incident marked ${nextStatus}`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not update incident status.");
    }
  }

  const activeLangMeta =
    SUPPORTED_LANGUAGES.find(l => l.id === language) ?? SUPPORTED_LANGUAGES[0];

  function unlockAudioContext(): AudioContext | null {
    if (typeof window === "undefined") return null;
    const AudioCtxCtor =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtxCtor) return null;
    if (!audioCtxRef.current || audioCtxRef.current.state === "closed") {
      audioCtxRef.current = new AudioCtxCtor();
    }
    const ctx = audioCtxRef.current;
    if (ctx.state === "suspended") {
      ctx.resume().catch(() => {
        /* Browser will resume on next interaction if blocked. */
      });
    }
    try {
      const silent = ctx.createBuffer(1, 1, 22050);
      const src = ctx.createBufferSource();
      src.buffer = silent;
      src.connect(ctx.destination);
      src.start(0);
    } catch {
      /* Ignore silent unlock error. */
    }
    return ctx;
  }

  function stopSpeaking() {
    ttsRequestSeqRef.current += 1;
    if (audioSourceRef.current) {
      try {
        audioSourceRef.current.onended = null;
        audioSourceRef.current.stop();
        audioSourceRef.current.disconnect();
      } catch {
        /* Ignore already-stopped source. */
      }
      audioSourceRef.current = null;
    }
    if (typeof window !== "undefined" && "speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    setTtsLoadingMsgId(null);
    setSpeakingMsgId(null);
  }

  function releaseMicrophoneStream() {
    if (recordTimeoutRef.current !== null && typeof window !== "undefined") {
      window.clearTimeout(recordTimeoutRef.current);
      recordTimeoutRef.current = null;
    }
    if (mediaStreamRef.current) {
      mediaStreamRef.current.getTracks().forEach(track => track.stop());
      mediaStreamRef.current = null;
    }
    mediaRecorderRef.current = null;
  }

  function prepareSingleSpeechText(raw: string): string {
    const cleaned = raw
      .replace(/```[\s\S]*?```/g, " ")
      .replace(/`([^`]+)`/g, "$1")
      .replace(/\*\*([^*]+)\*\*/g, "$1")
      .replace(/\*([^*]+)\*/g, "$1")
      .replace(/^#{1,6}\s+/gm, "")
      .replace(/^[\s]*[-*•]\s+/gm, "")
      .replace(/\s+/g, " ")
      .trim();
    const MAX_LEN = 550;
    if (cleaned.length <= MAX_LEN) return cleaned;
    const cut = cleaned.slice(0, MAX_LEN);
    const lastEnd = Math.max(
      cut.lastIndexOf("."),
      cut.lastIndexOf("!"),
      cut.lastIndexOf("?"),
      cut.lastIndexOf("।"),
      cut.lastIndexOf("॥")
    );
    return lastEnd > 140 ? cut.slice(0, lastEnd + 1) : cut;
  }

  async function fetchTtsAudio(
    spokenText: string,
    targetLang: SupportedLanguage
  ): Promise<{ bytes: Uint8Array; mimeType: string } | { error: string }> {
    const cacheKey = `${targetLang}:${spokenText}`;
    const cached = ttsClientCacheRef.current.get(cacheKey);
    if (cached) {
      return { bytes: cached, mimeType: "audio/wav" };
    }
    try {
      const r = await fetch("/api/assistant/tts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: spokenText, language: targetLang })
      });
      const data: { audioBase64?: string; mimeType?: string; error?: string } = await r.json().catch(() => ({}));
      if (!r.ok || !data.audioBase64) {
        return { error: data.error || `Voice playback failed (HTTP ${r.status}).` };
      }
      const binary = window.atob(data.audioBase64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      if (ttsClientCacheRef.current.size >= 30) {
        const firstKey = ttsClientCacheRef.current.keys().next().value;
        if (firstKey) ttsClientCacheRef.current.delete(firstKey);
      }
      ttsClientCacheRef.current.set(cacheKey, bytes);
      return { bytes, mimeType: data.mimeType || "audio/wav" };
    } catch {
      return { error: "Could not reach voice playback service." };
    }
  }

  async function decodeAudioChunk(ctx: AudioContext, bytes: Uint8Array): Promise<AudioBuffer> {
    const isRiffWav =
      bytes.length > 12 &&
      bytes[0] === 0x52 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x46;

    if (isRiffWav) {
      const arrayBuffer = new ArrayBuffer(bytes.byteLength);
      new Uint8Array(arrayBuffer).set(bytes);
      return await ctx.decodeAudioData(arrayBuffer);
    }

    // Raw 16-bit little-endian mono PCM at 24kHz fallback
    const sampleCount = Math.floor(bytes.byteLength / 2);
    const buffer = ctx.createBuffer(1, sampleCount, 24000);
    const channel = buffer.getChannelData(0);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    for (let i = 0; i < sampleCount; i += 1) {
      channel[i] = view.getInt16(i * 2, true) / 32768;
    }
    return buffer;
  }

  function playDecodedBuffer(ctx: AudioContext, audioBuffer: AudioBuffer, reqSeq: number): Promise<void> {
    return new Promise((resolve, reject) => {
      if (reqSeq !== ttsRequestSeqRef.current) {
        resolve();
        return;
      }
      try {
        const source = ctx.createBufferSource();
        source.buffer = audioBuffer;
        source.connect(ctx.destination);
        audioSourceRef.current = source;
        source.onended = () => {
          if (audioSourceRef.current === source) {
            audioSourceRef.current = null;
          }
          resolve();
        };
        source.start(0);
      } catch (err) {
        reject(err);
      }
    });
  }

  function findMatchingBrowserVoice(targetLang: SupportedLanguage): SpeechSynthesisVoice | undefined {
    if (typeof window === "undefined" || !("speechSynthesis" in window)) return undefined;
    const targetMeta = SUPPORTED_LANGUAGES.find(l => l.id === targetLang) ?? activeLangMeta;
    const fullCode = targetMeta.speechLang.toLowerCase();
    const prefix = fullCode.split("-")[0];
    const voices = window.speechSynthesis.getVoices();
    return (
      voices.find(v => v.lang.toLowerCase() === fullCode) ||
      voices.find(v => v.lang.toLowerCase().startsWith(`${prefix}-`) || v.lang.toLowerCase() === prefix)
    );
  }

  function speakWithBrowserVoice(text: string, msgId: string, targetLang: SupportedLanguage): boolean {
    if (typeof window === "undefined" || !("speechSynthesis" in window)) {
      return false;
    }
    const targetMeta = SUPPORTED_LANGUAGES.find(l => l.id === targetLang) ?? activeLangMeta;
    const matched = findMatchingBrowserVoice(targetLang);
    if (!matched) {
      return false;
    }
    const cleaned = prepareSingleSpeechText(text);
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(cleaned);
    utterance.lang = matched.lang || targetMeta.speechLang;
    utterance.voice = matched;
    utterance.onend = () => setSpeakingMsgId(prev => (prev === msgId ? null : prev));
    utterance.onerror = () => setSpeakingMsgId(prev => (prev === msgId ? null : prev));
    setSpeakingMsgId(msgId);
    window.speechSynthesis.speak(utterance);
    return true;
  }

  async function speakText(text: string, msgId: string, overrideLang?: SupportedLanguage) {
    if (typeof window === "undefined") return;
    if (speakingMsgId === msgId || ttsLoadingMsgId === msgId) {
      stopSpeaking();
      return;
    }
    stopSpeaking();

    const targetLang = overrideLang || language;

    // Use unlimited zero-quota local browser voice first when an exact voice is installed on the device
    if (speakWithBrowserVoice(text, msgId, targetLang)) {
      return;
    }

    // Unlock AudioContext synchronously during the click gesture before any async fetch
    const ctx = unlockAudioContext();
    const reqSeq = ++ttsRequestSeqRef.current;
    const spokenText = prepareSingleSpeechText(text);
    if (!spokenText) return;

    setTtsLoadingMsgId(msgId);

    let serverTtsError: string | null = null;
    if (ctx) {
      try {
        const result = await fetchTtsAudio(spokenText, targetLang);
        if (reqSeq !== ttsRequestSeqRef.current) return;

        if ("error" in result) {
          serverTtsError = result.error;
        } else {
          if (ctx.state === "suspended") {
            await ctx.resume();
          }
          const audioBuffer = await decodeAudioChunk(ctx, result.bytes);
          if (reqSeq !== ttsRequestSeqRef.current) return;

          setTtsLoadingMsgId(null);
          setSpeakingMsgId(msgId);
          await playDecodedBuffer(ctx, audioBuffer, reqSeq);
          if (reqSeq === ttsRequestSeqRef.current) {
            setSpeakingMsgId(prev => (prev === msgId ? null : prev));
          }
          return;
        }
      } catch {
        serverTtsError = `Could not decode ${targetLang} voice audio.`;
      }
    }

    if (reqSeq !== ttsRequestSeqRef.current) return;
    setTtsLoadingMsgId(null);

    showToast(
      serverTtsError ||
        `${targetLang} voice playback is temporarily unavailable — wait a few seconds and tap Listen again.`
    );
  }

  function startBrowserSpeechRecognition(targetLang: SupportedLanguage) {
    if (typeof window === "undefined") return false;
    const SpeechRecCtor =
      (window as unknown as { SpeechRecognition?: new () => any; webkitSpeechRecognition?: new () => any }).SpeechRecognition ||
      (window as unknown as { webkitSpeechRecognition?: new () => any }).webkitSpeechRecognition;
    if (!SpeechRecCtor) return false;
    const targetMeta = SUPPORTED_LANGUAGES.find(l => l.id === targetLang) ?? activeLangMeta;
    try {
      const recognition = new SpeechRecCtor();
      recognition.lang = targetMeta.speechLang;
      recognition.interimResults = false;
      recognition.maxAlternatives = 1;
      recognition.onstart = () => setVoiceListening(true);
      recognition.onend = () => setVoiceListening(false);
      recognition.onerror = () => {
        setVoiceListening(false);
        showToast(`Could not capture ${targetLang} voice audio. Check microphone permissions.`);
      };
      recognition.onresult = (event: { results?: ArrayLike<ArrayLike<{ transcript?: string }>> }) => {
        const transcript = event.results?.[0]?.[0]?.transcript?.trim();
        if (transcript) {
          setChatInput(transcript);
          sendChatMessage(transcript);
        }
      };
      recognitionRef.current = recognition;
      recognition.start();
      return true;
    } catch {
      setVoiceListening(false);
      return false;
    }
  }

  async function toggleVoiceInput() {
    if (voiceTranscribing) return;
    unlockAudioContext();
    if (voiceListening) {
      if (mediaRecorderRef.current && mediaRecorderRef.current.state !== "inactive") {
        mediaRecorderRef.current.stop();
        return;
      }
      try {
        recognitionRef.current?.stop();
      } catch {
        /* Ignore stop error. */
      }
      setVoiceListening(false);
      return;
    }
    if (typeof window === "undefined") return;

    const capturedLanguage = language;
    const supportsRecorder =
      typeof navigator !== "undefined" &&
      Boolean(navigator.mediaDevices?.getUserMedia) &&
      typeof MediaRecorder !== "undefined";

    if (supportsRecorder) {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        mediaStreamRef.current = stream;
        const preferredMime =
          MediaRecorder.isTypeSupported("audio/webm;codecs=opus")
            ? "audio/webm;codecs=opus"
            : MediaRecorder.isTypeSupported("audio/webm")
              ? "audio/webm"
              : MediaRecorder.isTypeSupported("audio/mp4")
                ? "audio/mp4"
                : "";
        const recorder = preferredMime
          ? new MediaRecorder(stream, { mimeType: preferredMime })
          : new MediaRecorder(stream);
        recordChunksRef.current = [];

        recorder.ondataavailable = (ev: BlobEvent) => {
          if (ev.data && ev.data.size > 0) {
            recordChunksRef.current.push(ev.data);
          }
        };

        recorder.onstop = async () => {
          setVoiceListening(false);
          const chunks = recordChunksRef.current;
          recordChunksRef.current = [];
          const mimeType = recorder.mimeType || preferredMime || "audio/webm";
          releaseMicrophoneStream();

          if (chunks.length === 0) {
            showToast("No speech detected — tap mic and speak clearly.");
            return;
          }

          const blob = new Blob(chunks, { type: mimeType });
          if (blob.size < 400) {
            showToast("Recording was too short — please speak for at least 1 second.");
            return;
          }

          setVoiceTranscribing(true);
          try {
            const base64Audio = await new Promise<string>((resolve, reject) => {
              const reader = new FileReader();
              reader.onloadend = () => {
                const resStr = String(reader.result || "");
                const idx = resStr.indexOf(",");
                resolve(idx >= 0 ? resStr.slice(idx + 1) : resStr);
              };
              reader.onerror = () => reject(new Error("Could not read recorded audio."));
              reader.readAsDataURL(blob);
            });

            const r = await fetch("/api/assistant/transcribe", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                audioBase64: base64Audio,
                mimeType,
                language: capturedLanguage
              })
            });
            const data: { transcript?: string; error?: string } = await r.json().catch(() => ({}));
            if (!r.ok || !data.transcript) {
              showToast(data.error || `Could not transcribe ${capturedLanguage} audio.`);
              return;
            }
            setChatInput(data.transcript);
            await sendChatMessage(data.transcript, capturedLanguage);
          } catch {
            showToast(`Could not transcribe ${capturedLanguage} voice right now.`);
          } finally {
            setVoiceTranscribing(false);
          }
        };

        recorder.onerror = () => {
          setVoiceListening(false);
          releaseMicrophoneStream();
          showToast("Microphone recording error. Please check permissions.");
        };

        mediaRecorderRef.current = recorder;
        recorder.start();
        setVoiceListening(true);
        showToast(`Listening in ${capturedLanguage} — tap mic again to send`);
        recordTimeoutRef.current = window.setTimeout(() => {
          if (mediaRecorderRef.current && mediaRecorderRef.current.state !== "inactive") {
            mediaRecorderRef.current.stop();
          }
        }, 20000);
        return;
      } catch (err) {
        releaseMicrophoneStream();
        const errName = (err as { name?: string })?.name || "";
        if (errName === "NotAllowedError" || errName === "PermissionDeniedError") {
          showToast("Microphone access was blocked. Allow microphone permission in your browser.");
          return;
        }
      }
    }

    if (!startBrowserSpeechRecognition(capturedLanguage)) {
      showToast("Voice input is not supported in this browser — please type your question.");
    }
  }

  async function sendChatMessage(textToSend?: string, overrideLanguage?: SupportedLanguage) {
    const trimmed = (textToSend ?? chatInput).trim();
    if (!trimmed) {
      setMessages(prev => [
        ...prev,
        { id: crypto.randomUUID(), role: "error", text: "Please enter a privacy question." }
      ]);
      return;
    }
    if (autoSpeak) {
      unlockAudioContext();
    }
    const targetLang = overrideLanguage || language;
    setChatInput("");
    const userMsg: ChatMessage = { id: crypto.randomUUID(), role: "user", text: trimmed };
    const recentHistory = messages
      .filter((m): m is { id: string; role: "user" | "assistant"; text: string } => m.role === "user" || m.role === "assistant")
      .slice(-6)
      .map(m => ({ role: m.role, text: m.text }));
    setMessages(prev => [...prev, userMsg]);
    setChatBusy(true);
    try {
      const r = await fetch("/api/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: trimmed,
          language: targetLang,
          copilotMode,
          history: recentHistory,
          context: {
            inventoryCount: inventory.length,
            riskLevel: latestLevel,
            riskScore: latestRisk,
            openAlerts: openAlerts.length,
            completedChecks: completedSteps.length,
            latestQuizSummary: quizHistory[0]
              ? `${quizHistory[0].topic} (${quizHistory[0].score}/${quizHistory[0].total})`
              : undefined
          }
        })
      });
      const rawText = await r.text();
      let data: {
        answer?: string;
        error?: string;
        sources?: { id: string; title: string; source: string; category: string; relevanceScore: number }[];
      } = {};
      try {
        data = JSON.parse(rawText);
      } catch {
        data = {};
      }
      if (!r.ok) {
        setMessages(prev => [
          ...prev,
          { id: crypto.randomUUID(), role: "error", text: data.error || `Unable to reach the AI assistant (HTTP ${r.status}).` }
        ]);
      } else {
        const answerText = data.answer || "No response returned.";
        const replyId = crypto.randomUUID();
        setMessages(prev => [
          ...prev,
          {
            id: replyId,
            role: "assistant",
            text: answerText,
            language: targetLang,
            sources: Array.isArray(data.sources) ? data.sources : undefined
          }
        ]);
        if (autoSpeak) {
          speakText(answerText, replyId, targetLang);
        }

        // Save Q&A to History
        const entryId = crypto.randomUUID();
        if (authUser) {
          try {
            const saved = await createUserChatHistoryEntry(authUser.uid, {
              id: entryId,
              question: trimmed,
              answer: answerText,
              riskLevel: latestLevel
            });
            setChatHistory(prev => [saved, ...prev].slice(0, 40));
          } catch {
            /* Keep conversation visible even if history write fails. */
          }
        } else {
          const localEntry: CloudChatHistoryEntry = {
            id: entryId,
            question: trimmed,
            answer: answerText,
            riskLevel: (latestLevel === "Low" || latestLevel === "Moderate" || latestLevel === "High" || latestLevel === "Critical")
              ? latestLevel
              : "Moderate",
            createdAt: new Date().toISOString()
          };
          setChatHistory(prev => [localEntry, ...prev].slice(0, 40));
        }
      }
    } catch {
      setMessages(prev => [
        ...prev,
        { id: crypto.randomUUID(), role: "error", text: "Assistant service is unavailable. Please try again shortly." }
      ]);
    } finally {
      setChatBusy(false);
    }
  }

  async function handleTranslateRecommendations() {
    if (language === "English") {
      setTranslatedRecs(null);
      return;
    }
    const itemsToTranslate =
      smartRecs.length > 0
        ? smartRecs.map(r => `${r.title}: ${r.action}`)
        : recommendations;
    setTranslatingRecs(true);
    setErrorMessage(null);
    try {
      const r = await fetch("/api/assistant/translate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ items: itemsToTranslate, language })
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "Translation failed.");
      const translatedItems = Array.isArray(data.translated)
        ? data.translated
        : Array.isArray(data.translations)
          ? data.translations
          : null;
      if (translatedItems) {
        setTranslatedRecs({ language, items: translatedItems });
        showToast(`Recommendations translated to ${language}`);
      }
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not translate recommendations.");
    } finally {
      setTranslatingRecs(false);
    }
  }

  async function applyRemediationAndRecalculate() {
    const reduction = smartRecs
      .filter(r => completedSteps.includes(r.title))
      .reduce((acc, r) => acc + r.impactPoints, 0);
    const recalculatedScore = Math.max(5, latestRisk - reduction);
    const recalculatedLevel: RiskLevel =
      recalculatedScore >= 75
        ? "Critical"
        : recalculatedScore >= 50
          ? "High"
          : recalculatedScore >= 25
            ? "Moderate"
            : "Low";
    const updatedAssessment: CloudAssessment = {
      id: crypto.randomUUID(),
      score: recalculatedScore,
      level: recalculatedLevel,
      inventoryCount: inventory.length,
      createdAt: new Date().toISOString(),
      factors: assessment?.factors ?? [
        { name: "Sharing exposure", score: Math.max(10, recalculatedScore), explanation: "Adjusted after completed privacy recommendations." },
        { name: "Protection control gaps", score: Math.max(5, recalculatedScore - 8), explanation: "Reflects remediations checked off in your action plan." },
        { name: "Purpose clarity", score: Math.max(5, recalculatedScore - 12), explanation: "Based on your current vault records." }
      ],
      recommendations: smartRecs.filter(r => !completedSteps.includes(r.title)).map(r => r.title)
    };
    if (authUser) {
      try {
        const saved = await createUserAssessment(authUser.uid, updatedAssessment);
        setAssessment(saved);
        setScanHistory(prev => [saved, ...prev].slice(0, 30));
      } catch {
        setAssessment(updatedAssessment);
        setScanHistory(prev => [updatedAssessment, ...prev].slice(0, 30));
      }
    } else {
      setAssessment(updatedAssessment);
      setScanHistory(prev => [updatedAssessment, ...prev].slice(0, 30));
    }
    recordAudit("Risk Recalculated After Remediation", "Recommendations", `New score ${recalculatedScore}/100 (-${reduction} pts)`, "success");
    showToast(`Risk recalculated: ${recalculatedScore}/100 (${recalculatedLevel})`);
  }

  function handleChatSubmit(e: React.FormEvent) {
    e.preventDefault();
    sendChatMessage();
  }

  async function toggleRecommendation(text: string) {
    const next = completedSteps.includes(text)
      ? completedSteps.filter(item => item !== text)
      : [...completedSteps, text];
    setCompletedSteps(next);
    if (authUser) {
      try {
        await saveUserCompletedSteps(authUser.uid, next);
      } catch {
        setErrorMessage("Could not sync checklist progress.");
      }
    }
  }

  async function resetChecklist() {
    setCompletedSteps([]);
    if (authUser) {
      try {
        await saveUserCompletedSteps(authUser.uid, []);
      } catch {
        setErrorMessage("Could not reset synced checklist.");
        return;
      }
    }
    showToast("Checklist progress reset");
  }

  function openProfileSheet() {
    setProfileDraft(profile);
    setProfileSheetOpen(true);
  }

  async function saveProfile(e: React.FormEvent) {
    e.preventDefault();
    const cleaned: UserProfile = {
      ...profileDraft,
      name: profileDraft.name.trim() || authUser?.displayName || "Demo User",
      email: profileDraft.email.trim() || authUser?.email || "demo.user@example.com",
      workspace: profileDraft.workspace.trim() || "Personal workspace",
      goal: profileDraft.goal.trim() || defaultProfile.goal
    };
    setProfile(cleaned);
    setProfileSheetOpen(false);
    if (authUser) {
      try {
        await saveUserProfileDetails(authUser.uid, {
          name: cleaned.name,
          email: cleaned.email,
          workspace: cleaned.workspace,
          goal: cleaned.goal
        });
      } catch {
        setErrorMessage("Could not save profile changes to your account.");
        return;
      }
    }
    showToast("Profile updated");
  }

  async function toggleProfilePref(key: "reviewReminders" | "weeklyScanNudge" | "strictSharingAlerts") {
    const next: UserProfile = { ...profile, [key]: !profile[key] };
    setProfile(next);
    if (authUser) {
      try {
        await saveUserPreferences(authUser.uid, {
          reviewReminders: next.reviewReminders,
          weeklyScanNudge: next.weeklyScanNudge,
          strictSharingAlerts: next.strictSharingAlerts
        });
      } catch {
        setErrorMessage("Could not save preference to your account.");
      }
    }
  }

  async function removeScanHistoryItem(id: string) {
    try {
      if (authUser) {
        await deleteUserAssessment(authUser.uid, id);
      }
      setScanHistory(prev => prev.filter(item => item.id !== id));
      if (assessment?.id === id) {
        setAssessment(scanHistory.find(item => item.id !== id) ?? null);
      }
      showToast("Scan removed from history");
    } catch {
      setErrorMessage("Could not delete scan history item.");
    }
  }

  async function removeChatHistoryItem(id: string) {
    try {
      if (authUser) {
        await deleteUserChatHistoryEntry(authUser.uid, id);
      }
      setChatHistory(prev => prev.filter(item => item.id !== id));
      showToast("Chat entry removed");
    } catch {
      setErrorMessage("Could not delete chat history item.");
    }
  }

  function exportPdfReport() {
    try {
      downloadPrivacyPdfReport({
        profile: {
          name: profile.name,
          email: profile.email,
          workspace: profile.workspace
        },
        privacyHealth,
        latestRisk,
        latestLevel,
        assessment,
        scanHistory,
        openAlertsCount: openAlerts.length,
        inventory,
        recommendations: smartRecs.length > 0 ? smartRecs.map(r => `[${r.severity}] ${r.title}`) : recommendations,
        completedSteps
      });
      recordAudit("PDF Security Report Exported", "Reports", `Exported visual PDF report (Risk ${latestRisk}/100)`, "success");
      showToast("PDF report with charts downloaded");
    } catch {
      setErrorMessage("Could not generate PDF report. Please try again.");
    }
  }

  function exportJsonReport() {
    const payload = {
      app: "PrivacyShield",
      exportedAt: new Date().toISOString(),
      profile: {
        name: profile.name,
        email: profile.email,
        workspace: profile.workspace,
        goal: profile.goal
      },
      privacyHealthScore: privacyHealth,
      latestAssessment: assessment,
      scanHistory,
      chatHistory,
      inventory
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    triggerBlobDownload(blob, `privacyshield-report-${new Date().toISOString().slice(0, 10)}.json`);
    showToast("JSON report downloaded");
  }

  const recommendations = assessment?.recommendations ?? [
    "Review location permissions for apps that do not need them.",
    "Enable multi-factor authentication on important accounts.",
    "Check whether profile information is visible publicly."
  ];

  const sharedCount = inventory.filter(x => x.shared).length;
  const privateCount = inventory.length - sharedCount;
  const sharedPct = inventory.length ? Math.round((sharedCount / inventory.length) * 100) : 0;
  const reviewItems = useMemo(() => inventory.filter(x => needsReview(x.protection)), [inventory]);
  const openAlerts = useMemo(() => alerts.filter(a => !a.acknowledged), [alerts]);
  const totalAlertBadge = reviewItems.length + openAlerts.length;
  const totalHistoryCount = scanHistory.length + chatHistory.length;

  const filteredInventory = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return inventory.filter(item => {
      if (vaultFilter === "shared" && !item.shared) return false;
      if (vaultFilter === "private" && item.shared) return false;
      if (vaultFilter === "review" && !needsReview(item.protection)) return false;
      if (!q) return true;
      const visiblePurpose = isEncryptedValue(item.purpose)
        ? (decryptedPurposes[item.id] || "encrypted")
        : item.purpose;
      return (
        item.service.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        visiblePurpose.toLowerCase().includes(q) ||
        item.protection.toLowerCase().includes(q)
      );
    });
  }, [inventory, vaultFilter, searchQuery, decryptedPurposes]);

  const desktopNavItems: { id: TabId; label: string }[] = [
    { id: "Home", label: "Home" },
    { id: "Vault", label: "Vault" },
    { id: "Tools", label: "Tools" },
    { id: "Scan", label: "Scan" },
    { id: "History", label: "History" },
    { id: "Ask AI", label: "Ask AI" },
    { id: "Profile", label: "Profile" },
    { id: "Admin", label: "Admin" }
  ];

  const mobileNavItems: { id: TabId; label: string; icon: typeof Home }[] = [
    { id: "Home", label: "Home", icon: Home },
    { id: "Vault", label: "Vault", icon: FolderLock },
    { id: "Tools", label: "Tools", icon: ShieldAlert },
    { id: "Ask AI", label: "Ask AI", icon: MessageSquare },
    { id: "Profile", label: "Profile", icon: UserRound }
  ];

  const shouldRenderLoginScreen = showLoginPage || (authReady && !authUser && !guestMode);

  if (shouldRenderLoginScreen) {
    return (
      <div className="login-page">
        <div className="login-card">
          <div className="login-brand">
            <span className="brand-mark login-mark" aria-hidden="true">
              <ShieldCheck size={24} />
            </span>
            <div>
              <h1>PrivacyShield</h1>
              <p className="subtext">Personal Privacy Vault & Risk Assistant</p>
            </div>
          </div>

          <div className="login-copy">
            <h2>Sign in to your workspace</h2>
            <p className="subtext">
              Sign in with Google to privately save your Data Vault, Privacy Scan History, and AI Assistant chats across sessions.
            </p>
          </div>

          {loginError && (
            <div className="inline-alert login-alert" role="alert">
              <div>
                <strong>Sign-in issue</strong>
                <p>{loginError}</p>
              </div>
              <button type="button" className="icon-touch-btn" aria-label="Dismiss sign-in error" onClick={() => setLoginError(null)}>
                <X size={16} />
              </button>
            </div>
          )}

          <div className="login-actions">
            <button
              type="button"
              className="google-signin-btn"
              onClick={handleGoogleLogin}
              disabled={authBusy}
            >
              <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
                <path fill="#4285F4" d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.51h6.47a5.54 5.54 0 0 1-2.4 3.63v3h3.88c2.27-2.09 3.54-5.17 3.54-8.87z" />
                <path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.94-2.91l-3.88-3c-1.07.72-2.44 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.96H1.28v3.1A12 12 0 0 0 12 24z" />
                <path fill="#FBBC05" d="M5.28 14.28A7.2 7.2 0 0 1 4.9 12c0-.79.14-1.56.38-2.28v-3.1H1.28A12 12 0 0 0 0 12c0 1.94.46 3.77 1.28 5.38l4-3.1z" />
                <path fill="#EA4335" d="M12 4.75c1.76 0 3.34.61 4.59 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.28 6.62l4 3.1c.95-2.85 3.6-4.97 6.72-4.97z" />
              </svg>
              <span>{authBusy ? "Opening Google Sign-In..." : "Continue with Google"}</span>
            </button>

            <div className="login-divider" aria-hidden="true">
              <span>or</span>
            </div>

            <button
              type="button"
              className="secondary-btn full"
              onClick={handleContinueAsGuest}
              disabled={authBusy}
            >
              <span>{guestMode ? "Back to Guest Workspace" : "Continue as Guest"}</span>
            </button>
          </div>

          <ul className="login-highlights">
            <li>
              <LockKeyhole size={15} />
              <span>Private owner-only Firebase storage for your vault & history</span>
            </li>
            <li>
              <History size={15} />
              <span>Track privacy scan scores and AI guidance over time</span>
            </li>
            <li>
              <FileText size={15} />
              <span>Export formatted PDF and JSON privacy summaries anytime</span>
            </li>
          </ul>
        </div>
      </div>
    );
  }

  return (
    <div className="app-root">
      {/* Unified App Bar */}
      <header className="app-header">
        <div className="app-header-inner">
          <button type="button" className="brand-wordmark" onClick={() => setTab("Home")}>
            <span className="brand-mark" aria-hidden="true">
              <ShieldCheck size={18} />
            </span>
            <span>PrivacyShield</span>
          </button>

          <nav className="desktop-nav" aria-label="Primary navigation">
            {desktopNavItems.map(item => (
              <button
                key={item.id}
                type="button"
                className={tab === item.id ? "desktop-nav-link active" : "desktop-nav-link"}
                onClick={() => setTab(item.id)}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="header-right">
            <PWAInstallButton compact />

            <button
              type="button"
              className={tab === "History" ? "icon-touch-btn mobile-only active-icon" : "icon-touch-btn mobile-only"}
              aria-label="Open history"
              onClick={() => setTab("History")}
            >
              <History size={20} />
            </button>

            <button
              type="button"
              className="icon-touch-btn mobile-only"
              aria-label="Privacy alerts"
              onClick={() => setAlertsSheetOpen(true)}
            >
              <Bell size={20} />
              {totalAlertBadge > 0 && <span className="alert-count">{totalAlertBadge}</span>}
            </button>

            {authUser ? (
              <button
                type="button"
                className="header-avatar-btn"
                aria-label="Open signed-in profile"
                onClick={() => setTab("Profile")}
              >
                {authUser.photoURL ? (
                  <img src={authUser.photoURL} alt={profile.name} referrerPolicy="no-referrer" />
                ) : (
                  <span>{getInitials(profile.name)}</span>
                )}
              </button>
            ) : (
              <button
                type="button"
                className="header-signin-btn"
                onClick={openLoginPage}
                disabled={authBusy}
              >
                <LogIn size={16} />
                <span>Login</span>
              </button>
            )}

            <button
              type="button"
              className="primary-btn desktop-only"
              onClick={runAssessment}
              disabled={scanBusy}
            >
              {scanBusy ? "Scanning..." : "Run Scan"}
            </button>
          </div>
        </div>
      </header>

      <div className={sidebarCollapsed ? "app-shell sidebar-collapsed" : "app-shell"}>
        {/* Desktop Cybersecurity Navigation Sidebar */}
        <aside className="app-sidebar" aria-label="Cybersecurity navigation sidebar">
          <div className="sidebar-top-row">
            {!sidebarCollapsed && <span className="sidebar-section-label">Cyber Command</span>}
            <button
              type="button"
              className="icon-touch-btn"
              style={{ width: "32px", height: "32px" }}
              aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
              onClick={() => setSidebarCollapsed(prev => !prev)}
            >
              {sidebarCollapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
            </button>
          </div>

          <div className="sidebar-group">
            {!sidebarCollapsed && <span className="sidebar-group-title">Overview</span>}
            <button
              type="button"
              className={tab === "Home" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => setTab("Home")}
              title="Security Dashboard"
            >
              <Home size={16} />
              {!sidebarCollapsed && <span>Security Dashboard</span>}
            </button>
            <button
              type="button"
              className={tab === "Vault" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => setTab("Vault")}
              title="Encrypted Data Vault"
            >
              <FolderLock size={16} />
              {!sidebarCollapsed && <span>Encrypted Vault</span>}
            </button>
            <button
              type="button"
              className={tab === "Scan" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => setTab("Scan")}
              title="Privacy Risk Audit"
            >
              <ScanSearch size={16} />
              {!sidebarCollapsed && <span>Privacy Audit</span>}
            </button>
          </div>

          <div className="sidebar-group">
            {!sidebarCollapsed && <span className="sidebar-group-title">Threat Defense</span>}
            <button
              type="button"
              className={tab === "Tools" && activeTool === "phishing" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("phishing"); setTab("Tools"); }}
              title="AI Threat Analyzer"
            >
              <ShieldAlert size={16} />
              {!sidebarCollapsed && <span>Threat Analyzer</span>}
            </button>
            <button
              type="button"
              className={tab === "Tools" && activeTool === "url_scanner" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("url_scanner"); setTab("Tools"); }}
              title="Malicious URL Scanner"
            >
              <Link2 size={16} />
              {!sidebarCollapsed && <span>URL Scanner</span>}
            </button>
            <button
              type="button"
              className={tab === "Tools" && activeTool === "password" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("password"); setTab("Tools"); }}
              title="Password Checker"
            >
              <KeyRound size={16} />
              {!sidebarCollapsed && <span>Password Checker</span>}
            </button>
            <button
              type="button"
              className={tab === "Tools" && activeTool === "breach" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("breach"); setTab("Tools"); }}
              title="Data Breach Awareness"
            >
              <DatabaseZap size={16} />
              {!sidebarCollapsed && <span>Breach Monitor</span>}
            </button>
            <button
              type="button"
              className={tab === "Tools" && activeTool === "incident" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("incident"); setTab("Tools"); }}
              title="Incident Response Center"
            >
              <LifeBuoy size={16} />
              {!sidebarCollapsed && <span>Incident Center</span>}
            </button>
          </div>

          <div className="sidebar-group">
            {!sidebarCollapsed && <span className="sidebar-group-title">AI &amp; Learning</span>}
            <button
              type="button"
              className={tab === "Ask AI" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => setTab("Ask AI")}
              title="AI Security Copilot & Voice"
            >
              <MessageSquare size={16} />
              {!sidebarCollapsed && <span>AI Security Copilot</span>}
            </button>
            <button
              type="button"
              className={tab === "Tools" && activeTool === "knowledge_base" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("knowledge_base"); setTab("Tools"); }}
              title="RAG Knowledge Base"
            >
              <BookOpen size={16} />
              {!sidebarCollapsed && <span>RAG Knowledge Base</span>}
            </button>
            <button
              type="button"
              className={tab === "Tools" && activeTool === "phishing_lab" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("phishing_lab"); setTab("Tools"); }}
              title="Phishing Simulation Lab"
            >
              <Sparkles size={16} />
              {!sidebarCollapsed && <span>Phishing Sim Lab</span>}
            </button>
            <button
              type="button"
              className={tab === "Tools" && activeTool === "tutor" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("tutor"); setTab("Tools"); }}
              title="Learning Path & Cyber Quiz"
            >
              <GraduationCap size={16} />
              {!sidebarCollapsed && <span>Learning Path &amp; Quiz</span>}
            </button>
          </div>

          <div className="sidebar-group">
            {!sidebarCollapsed && <span className="sidebar-group-title">Governance</span>}
            <button
              type="button"
              className={tab === "Tools" && activeTool === "hub" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => { setActiveTool("hub"); setTab("Tools"); }}
              title="All 16 Security Tools"
            >
              <Layers size={16} />
              {!sidebarCollapsed && <span>All 16 Tools</span>}
            </button>
            <button
              type="button"
              className="sidebar-link"
              onClick={exportPdfReport}
              title="Download PDF Report"
            >
              <FileText size={16} />
              {!sidebarCollapsed && <span>PDF Security Report</span>}
            </button>
            <button
              type="button"
              className={tab === "History" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => setTab("History")}
              title="Activity & Scan History"
            >
              <History size={16} />
              {!sidebarCollapsed && <span>History</span>}
            </button>
            <button
              type="button"
              className={tab === "Profile" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => setTab("Profile")}
              title="Settings & Privacy"
            >
              <SlidersHorizontal size={16} />
              {!sidebarCollapsed && <span>Settings</span>}
            </button>
            <button
              type="button"
              className={tab === "Admin" ? "sidebar-link active" : "sidebar-link"}
              onClick={() => setTab("Admin")}
              title="Organization Admin"
            >
              <Building2 size={16} />
              {!sidebarCollapsed && <span>Admin</span>}
            </button>
          </div>
        </aside>

        <main className="app-main">
        {errorMessage && (
          <div className="inline-alert" role="alert">
            <div>
              <strong>Action needed</strong>
              <p>{errorMessage}</p>
            </div>
            <button type="button" className="icon-touch-btn" aria-label="Dismiss error" onClick={() => setErrorMessage(null)}>
              <X size={18} />
            </button>
          </div>
        )}

        {/* HOME VIEW */}
        {tab === "Home" && (
          <div className="screen-stack">
            {/* 1. SECURITY OVERVIEW */}
            <section className="hero-surface">
              <div className="hero-ring-block">
                <ScoreRing value={privacyHealth} label="Security score" tone={riskTone(latestLevel)} />
                <div className="hero-meta">
                  <h1>{authUser ? `Security Overview · ${profile.name.split(" ")[0]}` : "Security Overview"}</h1>
                  <p className="meta-line">
                    <span className={`tone-text ${riskTone(latestLevel)}`}>{latestLevel} risk</span>
                    <span aria-hidden="true">·</span>
                    <span className="tabular">{inventory.length} vault records</span>
                    <span aria-hidden="true">·</span>
                    <span>{authUser ? "Cloud synced" : "Guest workspace"}</span>
                  </p>
                  <p className="body-muted">
                    Monitor your overall security score, scan suspicious links and messages, run your privacy audit, and get voice-enabled multilingual guidance.
                  </p>
                  <div className="hero-actions">
                    <button type="button" className="primary-btn full-mobile" onClick={runAssessment} disabled={scanBusy}>
                      <ScanSearch size={18} />
                      <span>{scanBusy ? "Analyzing..." : "Run Security Scan"}</span>
                    </button>
                    <button type="button" className="secondary-btn full-mobile" onClick={openAddSheet}>
                      <Plus size={18} />
                      <span>Add Record</span>
                    </button>
                    <button type="button" className="secondary-btn full-mobile" onClick={exportPdfReport}>
                      <Download size={18} />
                      <span>PDF Report</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className="hero-kpi-strip" aria-label="Security overview metrics">
                <div className="hero-kpi-item">
                  <strong className={`tabular tone-text ${getIllustrativeRiskBand(latestRisk).tone}`}>
                    {latestRisk}/100 · {getIllustrativeRiskBand(latestRisk).label}
                  </strong>
                  <span>Illustrative risk score (0–100)</span>
                </div>
                <div className="hero-kpi-item">
                  <strong className="tabular">{completedSteps.length}/{recommendations.length}</strong>
                  <span>Privacy audit checks done</span>
                </div>
                <div className="hero-kpi-item">
                  <strong className="tabular">
                    {quizHistory.length > 0 ? `${quizHistory[0].score}/${quizHistory[0].total}` : "0 taken"}
                  </strong>
                  <span>Latest Cyber Quiz</span>
                </div>
                <div className="hero-kpi-item">
                  <strong className="tabular">
                    {simulationStats.completed > 0 ? `${simulationStats.avgAccuracy}% (${simulationStats.completed})` : "Ready"}
                  </strong>
                  <span>Phishing Lab accuracy</span>
                </div>
              </div>
            </section>

            {openAlerts.length > 0 && (
              <div className="inline-alert" style={{ marginBottom: 0 }}>
                <div>
                  <strong>{openAlerts[0].severity} Security Alert · {openAlerts[0].title}</strong>
                  <p>{openAlerts[0].detail}</p>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "8px", flexShrink: 0 }}>
                  <button
                    type="button"
                    className="secondary-btn compact-btn"
                    onClick={() => setAlertsSheetOpen(true)}
                  >
                    Review ({openAlerts.length})
                  </button>
                  <button
                    type="button"
                    className="secondary-btn compact-btn"
                    onClick={handleAcknowledgeAllAlerts}
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            )}

            {/* ALL 11 DASHBOARD FEATURE SECTIONS */}
            <section className="screen-stack" aria-label="Dashboard sections">
              <div className="dashboard-hub-header">
                <div>
                  <h2>Security Command Dashboard</h2>
                  <p className="subtext">Direct access to all protection, scanning, RAG knowledge base, AI assistant, and reporting modules</p>
                </div>
                <div className="dashboard-filter-bar" role="tablist" aria-label="Filter dashboard modules">
                  {(
                    [
                      { id: "all", label: "All (13)" },
                      { id: "protection", label: "Protection & XAI" },
                      { id: "ai", label: "Copilot, RAG & Lab" },
                      { id: "governance", label: "Audit & Reports" }
                    ] as const
                  ).map(opt => (
                    <button
                      key={opt.id}
                      type="button"
                      role="tab"
                      aria-selected={dashboardCategory === opt.id}
                      className={dashboardCategory === opt.id ? "dashboard-filter-btn active" : "dashboard-filter-btn"}
                      onClick={() => setDashboardCategory(opt.id)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="dashboard-sections-grid">
                {[
                  {
                    id: "overview",
                    group: "protection",
                    title: "Security Overview",
                    desc: "Overall security score, risk breakdown & trend history",
                    meta: `${privacyHealth}/100 · ${latestLevel} risk`,
                    cta: "Open Score",
                    tone: "teal",
                    icon: ShieldCheck,
                    onOpen: () => setTab("Scan")
                  },
                  {
                    id: "threat",
                    group: "protection",
                    title: "Threat Analyzer",
                    desc: "Analyze suspicious emails, SMS, WhatsApp & scam content",
                    meta: "Phishing & threat detection",
                    cta: "Analyze",
                    tone: "amber",
                    icon: ShieldAlert,
                    onOpen: () => {
                      setActiveTool("phishing");
                      setTab("Tools");
                    }
                  },
                  {
                    id: "url",
                    group: "protection",
                    title: "URL Scanner",
                    desc: "Website safety checking, HTTPS headers & spoof detection",
                    meta: "Live link & domain check",
                    cta: "Scan URL",
                    tone: "teal",
                    icon: Link2,
                    onOpen: () => {
                      setActiveTool("url_scanner");
                      setTab("Tools");
                    }
                  },
                  {
                    id: "password",
                    group: "protection",
                    title: "Password Checker",
                    desc: "Password strength, entropy check & secure generator",
                    meta: "100% local · never uploaded",
                    cta: "Check Now",
                    tone: "blue",
                    icon: KeyRound,
                    onOpen: () => {
                      setActiveTool("password");
                      setTab("Tools");
                    }
                  },
                  {
                    id: "audit",
                    group: "governance",
                    title: "Privacy Audit",
                    desc: "Interactive privacy checklist & GDPR / DPDP readiness",
                    meta: `${completedSteps.length} of ${recommendations.length} steps done`,
                    cta: "Review Audit",
                    tone: "teal",
                    icon: ClipboardCheck,
                    onOpen: () => {
                      const el = document.getElementById("privacy-audit-card");
                      if (el) {
                        el.scrollIntoView({ behavior: "smooth", block: "center" });
                      } else {
                        setActiveTool("compliance");
                        setTab("Tools");
                      }
                    }
                  },
                  {
                    id: "assistant",
                    group: "ai",
                    title: "AI Security Copilot",
                    desc: "Guided assistant for account protection, privacy settings & incidents",
                    meta: `${language} · 25 languages`,
                    cta: "Open Copilot",
                    tone: "blue",
                    icon: MessageSquare,
                    onOpen: () => setTab("Ask AI")
                  },
                  {
                    id: "rag_kb",
                    group: "ai",
                    title: "RAG Knowledge Base",
                    desc: "Source-grounded answers citing OWASP, NIST, CERT-In & DPDP guides",
                    meta: `${systemCapabilities?.ragArticlesCount ?? 8} offline-ready playbooks`,
                    cta: "Search KB",
                    tone: "blue",
                    icon: BookOpen,
                    onOpen: () => {
                      setActiveTool("knowledge_base");
                      setTab("Tools");
                    }
                  },
                  {
                    id: "phishing_lab",
                    group: "ai",
                    title: "Phishing Simulation Lab",
                    desc: "Safe fictional scam drills to practice spotting warning signs",
                    meta:
                      simulationStats.completed > 0
                        ? `${simulationStats.completed} drill(s) · ${simulationStats.avgAccuracy}% avg`
                        : "Fictional SMS, Email & WhatsApp",
                    cta: "Start Drill",
                    tone: "amber",
                    icon: Sparkles,
                    onOpen: () => {
                      setActiveTool("phishing_lab");
                      setTab("Tools");
                    }
                  },
                  {
                    id: "voice",
                    group: "ai",
                    title: "Voice Assistant",
                    desc: "Hands-free voice questions & spoken safety answers",
                    meta: autoSpeak ? "Voice playback enabled" : "Tap to enable voice",
                    cta: "Launch Voice",
                    tone: "teal",
                    icon: Mic,
                    onOpen: () => {
                      unlockAudioContext();
                      setAutoSpeak(true);
                      setTab("Ask AI");
                      showToast(`Voice Assistant ready in ${language} — tap the mic to speak`);
                    }
                  },
                  {
                    id: "quiz",
                    group: "ai",
                    title: "Cyber Quiz",
                    desc: "Security knowledge testing that personalizes your action plan",
                    meta:
                      quizHistory.length > 0
                        ? `Latest: ${quizHistory[0].score}/${quizHistory[0].total} · ${language}`
                        : `Interactive quiz · ${language}`,
                    cta: "Take Quiz",
                    tone: "amber",
                    icon: GraduationCap,
                    onOpen: () => {
                      setActiveTool("tutor");
                      setTab("Tools");
                    }
                  },
                  {
                    id: "incident",
                    group: "protection",
                    title: "Incident Center",
                    desc: "Step-by-step security recovery guidance & playbooks",
                    meta: "Hacked account & scam recovery",
                    cta: "Get Guidance",
                    tone: "amber",
                    icon: LifeBuoy,
                    onOpen: () => {
                      setActiveTool("incident");
                      setTab("Tools");
                    }
                  },
                  {
                    id: "reports",
                    group: "governance",
                    title: "Reports",
                    desc: "Downloadable PDF security & privacy assessment reports",
                    meta: `${scanHistory.length} scan(s) · ${inventory.length} record(s)`,
                    cta: "Download PDF",
                    tone: "slate",
                    icon: FileText,
                    onOpen: exportPdfReport
                  },
                  {
                    id: "settings",
                    group: "governance",
                    title: "Settings",
                    desc: "Language, dark/light theme, alerts & privacy controls",
                    meta: `${theme === "dark" ? "Dark" : "Light"} theme · ${language}`,
                    cta: "Customize",
                    tone: "slate",
                    icon: SlidersHorizontal,
                    onOpen: () => setTab("Profile")
                  }
                ]
                  .filter(item => dashboardCategory === "all" || item.group === dashboardCategory)
                  .map(item => {
                    const Icon = item.icon;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        className="dashboard-module-card"
                        onClick={item.onOpen}
                      >
                        <div className="module-top-row">
                          <div className="module-title-block">
                            <strong>{item.title}</strong>
                            <span>{item.desc}</span>
                          </div>
                          <span className={`tile-icon ${item.tone}`} aria-hidden="true">
                            <Icon size={20} />
                          </span>
                        </div>
                        <div className="module-footer-row">
                          <span className="tabular">{item.meta}</span>
                          <span className="module-cta-text">
                            {item.cta} <ChevronRight size={14} />
                          </span>
                        </div>
                      </button>
                    );
                  })}
              </div>
            </section>

            {/* Interactive Security Charts, Threat Statistics & Recent Activities */}
            <SecurityAnalyticsCharts
              scanHistory={scanHistory}
              latestRisk={latestRisk}
              metrics={threatMetrics}
              auditLogs={auditLogs}
              completedAudit={completedSteps.length}
              totalAudit={recommendations.length}
              onOpenTool={tool => {
                setActiveTool(tool);
                setTab("Tools");
              }}
            />

            <div className="desktop-split">
              {/* Privacy Audit Checklist */}
              <section id="privacy-audit-card" className="app-card">
                <div className="card-header">
                  <div>
                    <h2>Privacy Audit Checklist</h2>
                    <p className="subtext">Tap each item to mark your privacy safeguard complete</p>
                  </div>
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      setActiveTool("compliance");
                      setTab("Tools");
                    }}
                  >
                    Full Audit <ChevronRight size={15} />
                  </button>
                </div>
                <div className="tap-list">
                  {recommendations.slice(0, 4).map(rec => {
                    const done = completedSteps.includes(rec);
                    return (
                      <button
                        key={rec}
                        type="button"
                        className={done ? "tap-row completed" : "tap-row"}
                        onClick={() => toggleRecommendation(rec)}
                      >
                        <span className={done ? "check-box checked" : "check-box"} aria-hidden="true">
                          {done && <Check size={14} />}
                        </span>
                        <span className="row-text">{rec}</span>
                      </button>
                    );
                  })}
                </div>
              </section>

              {/* Sharing Snapshot */}
              <section className="app-card">
                <div className="card-header">
                  <div>
                    <h2>Data sharing overview</h2>
                    <p className="subtext">Distribution across your vault</p>
                  </div>
                  <button type="button" className="link-btn" onClick={() => setTab("Vault")}>
                    Manage <ChevronRight size={15} />
                  </button>
                </div>

                <div className="meter-block">
                  <div className="meter-numbers">
                    <div>
                      <strong className="tabular">{sharedPct}%</strong>
                      <span>Shared externally</span>
                    </div>
                    <div className="meter-right tabular">
                      {sharedCount} shared · {privateCount} private
                    </div>
                  </div>
                  <div className="progress-track" role="progressbar" aria-valuenow={sharedPct} aria-valuemin={0} aria-valuemax={100}>
                    <div className="progress-fill" style={{ width: `${sharedPct}%` }} />
                  </div>
                </div>

                <div className="compact-list">
                  {inventory.length === 0 ? (
                    <p className="subtext">No records in your vault yet. Tap Add Record to get started.</p>
                  ) : (
                    inventory.slice(0, 3).map(item => (
                      <button key={item.id} type="button" className="vault-row compact" onClick={() => openEditSheet(item)}>
                        <span className="row-icon">{categoryIcon(item.category)}</span>
                        <div className="row-body">
                          <strong>{item.service}</strong>
                          <span className="meta-line">
                            <span>{item.shared ? "Shared" : "Private"}</span>
                            <span aria-hidden="true">·</span>
                            <span>{item.protection}</span>
                          </span>
                        </div>
                        <ChevronRight size={16} className="chevron" />
                      </button>
                    ))
                  )}
                </div>
              </section>
            </div>

            {/* Feature D: Personalized Cybersecurity Recommendations */}
            <section className="app-card form-stack" aria-label="Personalized Cybersecurity Recommendations">
              <div className="card-header" style={{ marginBottom: 0 }}>
                <div>
                  <h2>Personalized Cybersecurity Recommendations</h2>
                  <p className="subtext">
                    Tailored from your quiz results, Phishing Lab drills, Privacy Audit progress, and vault records
                  </p>
                </div>
                <span className="meta-line tabular">
                  {quizHistory.length} quiz · {completedSteps.length} audit checks
                </span>
              </div>

              <div className="personalized-rec-grid">
                {smartRecs.slice(0, 4).map(rec => (
                  <div key={rec.id} className="tool-result-item form-stack" style={{ gap: "8px" }}>
                    <div className="factor-head">
                      <strong>{rec.title}</strong>
                      <span className={`tabular tone-text ${riskTone(rec.severity)}`}>
                        +{rec.impactPoints} pts · {rec.severity}
                      </span>
                    </div>
                    <p className="subtext">{rec.action}</p>
                    <div className="factor-head" style={{ marginTop: "auto", paddingTop: "4px" }}>
                      <span className="subtext">{rec.reason || "Tailored to your workspace"}</span>
                      <button
                        type="button"
                        className="link-btn compact-link"
                        onClick={() => openRecommendationTarget(rec.targetTool)}
                      >
                        Act now <ChevronRight size={14} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}

        {/* VAULT VIEW */}
        {tab === "Vault" && (
          <div className="screen-stack">
            <div className="screen-title-row">
              <div>
                <h1>Data Vault</h1>
                <p className="subtext">AES-256-GCM field encryption & secure deletion. Use synthetic entries only.</p>
              </div>
              <button type="button" className="primary-btn desktop-only" onClick={openAddSheet}>
                <Plus size={18} />
                <span>Add Record</span>
              </button>
            </div>

            {/* Feature 8: Advanced Data Encryption Key Bar */}
            <section className="vault-enc-bar" aria-label="Vault field-level encryption">
              <div className="vault-enc-title">
                <span className={vaultPassphrase ? "tile-icon teal" : "tile-icon slate"}>
                  {vaultPassphrase ? <Unlock size={18} /> : <Lock size={18} />}
                </span>
                <div>
                  <strong>AES-256-GCM Field Encryption: {vaultPassphrase ? "Unlocked" : "Locked"}</strong>
                  <p className="subtext">
                    {vaultPassphrase
                      ? "Passphrase held in memory only. Sensitive purpose fields encrypt before storage."
                      : "Enter a passphrase (6+ chars) to encrypt or decrypt sensitive vault notes."}
                  </p>
                </div>
              </div>
              {vaultPassphrase ? (
                <button type="button" className="secondary-btn compact-btn" onClick={handleLockVault}>
                  <Lock size={15} />
                  <span>Lock & Wipe Key</span>
                </button>
              ) : (
                <form className="inline-input-row" onSubmit={handleUnlockVault}>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={vaultKeyInput}
                    onChange={e => setVaultKeyInput(e.target.value)}
                    placeholder="Vault passphrase..."
                  />
                  <button type="submit" className="primary-btn compact-btn">
                    Unlock
                  </button>
                </form>
              )}
            </section>

            <div className="vault-toolbar">
              <label className="search-field">
                <Search size={18} className="search-icon" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={e => setSearchQuery(e.target.value)}
                  placeholder="Search services, categories, or notes..."
                />
              </label>

              <div className="segmented-bar" role="tablist" aria-label="Filter inventory">
                {([
                  { id: "all", label: `All (${inventory.length})` },
                  { id: "shared", label: `Shared (${sharedCount})` },
                  { id: "review", label: `Review (${reviewItems.length})` },
                  { id: "private", label: `Private (${privateCount})` }
                ] as { id: VaultFilter; label: string }[]).map(f => (
                  <button
                    key={f.id}
                    type="button"
                    role="tab"
                    aria-selected={vaultFilter === f.id}
                    className={vaultFilter === f.id ? "seg-btn active" : "seg-btn"}
                    onClick={() => setVaultFilter(f.id)}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            <section className="app-card list-card">
              {filteredInventory.length === 0 ? (
                <div className="empty-state">
                  <FolderLock size={28} />
                  <h3>No matching records</h3>
                  <p>Try another filter or add a synthetic service record to your vault.</p>
                  <button type="button" className="primary-btn" onClick={openAddSheet}>
                    <Plus size={18} />
                    <span>Add Record</span>
                  </button>
                </div>
              ) : (
                <div className="vault-list">
                  {filteredInventory.map(item => {
                    const flagged = needsReview(item.protection);
                    const encrypted = Boolean(item.encrypted || isEncryptedValue(item.purpose));
                    const displayPurpose = encrypted
                      ? (vaultPassphrase
                          ? (decryptedPurposes[item.id] ?? "Decrypting...")
                          : "Encrypted (AES-256-GCM) — unlock Vault above to view")
                      : item.purpose;
                    return (
                      <div key={item.id} className="vault-item-wrap">
                        <button type="button" className="vault-row" onClick={() => openEditSheet(item)}>
                          <span className={flagged ? "row-icon amber" : "row-icon"}>{categoryIcon(item.category)}</span>
                          <div className="row-body">
                            <strong>{item.service}</strong>
                            <span className="row-purpose">{displayPurpose}</span>
                            <span className="meta-line">
                              <span>{item.category}</span>
                              <span aria-hidden="true">·</span>
                              <span className={item.shared ? "tone-text moderate" : "tone-text low"}>
                                {item.shared ? "Shared" : "Private"}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className={flagged ? "tone-text high" : ""}>{item.protection}</span>
                              {encrypted && (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span className="enc-tag">AES-256-GCM</span>
                                </>
                              )}
                            </span>
                          </div>
                          <ChevronRight size={18} className="chevron" />
                        </button>
                        <div className="row-quick-actions">
                          <button type="button" className="icon-touch-btn" aria-label={`Edit ${item.service}`} onClick={() => openEditSheet(item)}>
                            <Pencil size={16} />
                          </button>
                          <button type="button" className="icon-touch-btn danger-icon" aria-label={`Delete ${item.service}`} onClick={() => deleteItem(item.id)}>
                            <Trash2 size={16} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            <button type="button" className="fab mobile-only" aria-label="Add inventory record" onClick={openAddSheet}>
              <Plus size={22} />
              <span>Add</span>
            </button>
          </div>
        )}

        {/* SECURITY & AI SUITE TOOLS VIEW (16 Interactive Modules) */}
        {tab === "Tools" && (
          <SecurityTools
            activeTool={activeTool}
            onSelectTool={setActiveTool}
            inventory={inventory}
            auditLogs={auditLogs}
            sessions={sessions}
            riskLevel={latestLevel}
            riskThreshold={riskThreshold}
            userEmail={profile.email}
            language={language}
            onLanguageChange={setLanguage}
            onEmitAlert={emitAlert}
            onRecordAudit={recordAudit}
            onQuizCompleted={handleQuizCompleted}
            onSimulationCompleted={handleSimulationCompleted}
            onTrackToolMetric={handleTrackToolMetric}
            quizHistory={quizHistory}
            simulationStats={simulationStats}
            completedAuditCount={completedSteps.length}
            onToast={showToast}
          />
        )}

        {/* SCAN VIEW */}
        {tab === "Scan" && (
          <div className="screen-stack">
            <div className="screen-title-row">
              <div>
                <h1>Privacy Scan</h1>
                <p className="subtext">Explainable risk score calculated from your vault records.</p>
              </div>
              <button
                type="button"
                className="link-btn"
                onClick={() => {
                  setHistorySubTab("scans");
                  setTab("History");
                }}
              >
                <History size={15} />
                <span>Scan history</span>
              </button>
            </div>

            <div className="desktop-split scan-split">
              <section className="app-card scan-summary">
                <ScoreRing value={latestRisk} label="Risk index" tone={riskTone(latestLevel)} invert />
                <h2 className={`tone-text ${riskTone(latestLevel)}`}>{latestLevel} risk</h2>
                <p className="subtext center-copy">
                  Educational indicator based on your entries — not a formal security audit or breach prediction.
                </p>
                {assessment?.createdAt && (
                  <p className="meta-line">
                    <span>Scanned {formatShortDateTime(assessment.createdAt)}</span>
                  </p>
                )}
                <div className="hero-actions" style={{ width: "100%", marginTop: "8px" }}>
                  <button type="button" className="primary-btn full" onClick={runAssessment} disabled={scanBusy}>
                    <ScanSearch size={18} />
                    <span>{scanBusy ? "Analyzing..." : "Recalculate Scan"}</span>
                  </button>
                  <button type="button" className="secondary-btn full" onClick={exportPdfReport}>
                    <FileText size={16} />
                    <span>PDF Report (Charts)</span>
                  </button>
                </div>
              </section>

              <section className="app-card">
                <div className="card-header">
                  <div>
                    <h2>Risk factors</h2>
                    <p className="subtext">Weighted breakdown by category</p>
                  </div>
                </div>
                <div className="factors-stack">
                  {(assessment?.factors ?? [
                    { name: "Sharing exposure", score: 45, explanation: "Some sample records are marked as shared." },
                    { name: "Protection control gaps", score: 35, explanation: "Review MFA and account protection settings." },
                    { name: "Purpose clarity", score: 30, explanation: "Check whether each data-sharing purpose is necessary." }
                  ]).map(factor => (
                    <div key={factor.name} className="factor-row">
                      <div className="factor-head">
                        <strong>{factor.name}</strong>
                        <span className="tabular">{factor.score}/100</span>
                      </div>
                      <div className="progress-track">
                        <div className="progress-fill warm" style={{ width: `${factor.score}%` }} />
                      </div>
                      <p className="subtext">{factor.explanation}</p>
                    </div>
                  ))}
                </div>
              </section>
            </div>

            {/* Feature 14: Predictive Privacy Risk Analytics */}
            <RiskTrendChart scanHistory={scanHistory} />

            {/* Feature 8 & 12: Smart Privacy Recommendation Engine + Live Recalculation + Multilingual Translation */}
            <section className="app-card form-stack">
              <div className="card-header" style={{ marginBottom: 0, flexWrap: "wrap" }}>
                <div>
                  <h2>Smart Privacy Recommendation Engine</h2>
                  <p className="subtext">Prioritized by severity — mark actions complete to project and recalculate your risk</p>
                </div>
                <div className="chat-controls">
                  <select
                    className="lang-select"
                    aria-label="Recommendation language"
                    value={language}
                    onChange={e => setLanguage(e.target.value as SupportedLanguage)}
                  >
                    {SUPPORTED_LANGUAGES.map(l => (
                      <option key={l.id} value={l.id}>{l.label}</option>
                    ))}
                  </select>
                  {language !== "English" && (
                    <button
                      type="button"
                      className="secondary-btn compact-btn"
                      onClick={handleTranslateRecommendations}
                      disabled={translatingRecs}
                    >
                      <Languages size={14} />
                      <span>{translatingRecs ? "Translating..." : "Translate"}</span>
                    </button>
                  )}
                </div>
              </div>

              {(() => {
                const reduction = smartRecs
                  .filter(r => completedSteps.includes(r.title))
                  .reduce((sum, r) => sum + r.impactPoints, 0);
                const projected = Math.max(5, latestRisk - reduction);
                const projectedLvl =
                  projected >= 75 ? "Critical" : projected >= 50 ? "High" : projected >= 25 ? "Moderate" : "Low";
                return (
                  <div className="remediation-summary">
                    <div>
                      <strong>
                        Projected Risk After Remediation:{" "}
                        <span className={`tabular tone-text ${riskTone(projectedLvl)}`}>
                          {projected}/100 ({projectedLvl})
                        </span>
                      </strong>
                      <p className="subtext tabular">
                        Current {latestRisk}/100 → -{reduction} pts from {smartRecs.filter(r => completedSteps.includes(r.title)).length}/{smartRecs.length} completed step(s)
                      </p>
                    </div>
                    <button
                      type="button"
                      className="primary-btn compact-btn"
                      disabled={reduction === 0}
                      onClick={applyRemediationAndRecalculate}
                    >
                      <Sparkles size={14} />
                      <span>Recalculate Risk</span>
                    </button>
                  </div>
                );
              })()}

              <div className="tap-list">
                {smartRecs.map((rec, index) => {
                  const done = completedSteps.includes(rec.title);
                  const translatedLine =
                    translatedRecs && translatedRecs.language === language ? translatedRecs.items[index] : null;
                  return (
                    <button key={rec.id} type="button" className={done ? "tap-row completed" : "tap-row"} onClick={() => toggleRecommendation(rec.title)}>
                      <span className={done ? "step-index done" : "step-index tabular"}>
                        {done ? <Check size={14} /> : index + 1}
                      </span>
                      <div className="row-body">
                        <span className="row-text">{rec.title}</span>
                        <span className="subtext">{rec.action}</span>
                        {translatedLine && (
                          <span className="subtext" style={{ color: "var(--accent)", marginTop: "3px" }}>
                            {language}: {translatedLine}
                          </span>
                        )}
                        <span className="meta-line" style={{ marginTop: "2px" }}>
                          <span className={`tone-text ${riskTone(rec.severity)}`}>{rec.severity} priority</span>
                          <span aria-hidden="true">·</span>
                          <span className="tabular">-{rec.impactPoints} risk pts</span>
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>
          </div>
        )}

        {/* HISTORY VIEW (SCAN HISTORY + AI CHAT HISTORY) */}
        {tab === "History" && (
          <div className="screen-stack">
            <div className="screen-title-row">
              <div>
                <h1>Activity History</h1>
                <p className="subtext">
                  {authUser
                    ? "Saved privately to your signed-in Google account."
                    : "Stored locally on this device. Sign in to sync across devices."}
                </p>
              </div>
              {!authUser && (
                <button type="button" className="secondary-btn" onClick={openLoginPage} disabled={authBusy}>
                  <LogIn size={16} />
                  <span>Login</span>
                </button>
              )}
            </div>

            <div className="segmented-bar" role="tablist" aria-label="History type">
              <button
                type="button"
                role="tab"
                aria-selected={historySubTab === "scans"}
                className={historySubTab === "scans" ? "seg-btn active" : "seg-btn"}
                onClick={() => setHistorySubTab("scans")}
              >
                Scan History ({scanHistory.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={historySubTab === "chats"}
                className={historySubTab === "chats" ? "seg-btn active" : "seg-btn"}
                onClick={() => setHistorySubTab("chats")}
              >
                AI Chat History ({chatHistory.length})
              </button>
            </div>

            {historySubTab === "scans" && (
              <section className="app-card list-card">
                {scanHistory.length === 0 ? (
                  <div className="empty-state">
                    <Clock size={28} />
                    <h3>No scans recorded yet</h3>
                    <p>Run a privacy scan to save a timestamped snapshot of your score and factors.</p>
                    <button type="button" className="primary-btn" onClick={runAssessment} disabled={scanBusy}>
                      <ScanSearch size={18} />
                      <span>{scanBusy ? "Analyzing..." : "Run First Scan"}</span>
                    </button>
                  </div>
                ) : (
                  <div className="history-list">
                    {scanHistory.map(item => (
                      <div key={item.id} className="history-item">
                        <button
                          type="button"
                          className="history-main"
                          onClick={() => {
                            setAssessment(item);
                            setTab("Scan");
                          }}
                        >
                          <div className={`score-square ${riskTone(item.level)} tabular`}>
                            {item.score}
                          </div>
                          <div className="row-body">
                            <strong>{item.level} risk · Privacy score {Math.max(0, 100 - item.score)}</strong>
                            <span className="meta-line">
                              <span>{formatShortDateTime(item.createdAt)}</span>
                              <span aria-hidden="true">·</span>
                              <span className="tabular">{item.inventoryCount} vault records</span>
                            </span>
                            {item.recommendations[0] && (
                              <span className="row-purpose">{item.recommendations[0]}</span>
                            )}
                          </div>
                          <ChevronRight size={16} className="chevron" />
                        </button>
                        <button
                          type="button"
                          className="icon-touch-btn danger-icon"
                          aria-label="Delete scan entry"
                          onClick={() => removeScanHistoryItem(item.id)}
                        >
                          <Trash2 size={16} />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}

            {historySubTab === "chats" && (
              <section className="app-card list-card">
                {chatHistory.length === 0 ? (
                  <div className="empty-state">
                    <MessageSquare size={28} />
                    <h3>No assistant history yet</h3>
                    <p>Questions and answers from the Privacy Assistant will be saved here automatically.</p>
                    <button type="button" className="primary-btn" onClick={() => setTab("Ask AI")}>
                      <MessageSquare size={18} />
                      <span>Open Privacy Assistant</span>
                    </button>
                  </div>
                ) : (
                  <div className="chat-history-list">
                    {chatHistory.map(entry => (
                      <article key={entry.id} className="chat-history-card">
                        <div className="chat-history-top">
                          <span className="meta-line">
                            <span>{formatShortDateTime(entry.createdAt)}</span>
                            <span aria-hidden="true">·</span>
                            <span className={`tone-text ${riskTone(entry.riskLevel)}`}>{entry.riskLevel} risk context</span>
                          </span>
                          <div className="chat-history-actions">
                            <button
                              type="button"
                              className="link-btn compact-link"
                              onClick={() => {
                                setChatInput(entry.question);
                                setTab("Ask AI");
                              }}
                            >
                              Ask again
                            </button>
                            <button
                              type="button"
                              className="icon-touch-btn danger-icon"
                              aria-label="Delete chat history entry"
                              onClick={() => removeChatHistoryItem(entry.id)}
                            >
                              <Trash2 size={16} />
                            </button>
                          </div>
                        </div>
                        <strong className="history-question">{entry.question}</strong>
                        <p className="history-answer">{entry.answer}</p>
                      </article>
                    ))}
                  </div>
                )}
              </section>
            )}
          </div>
        )}

        {/* ASK AI VIEW (#1 Chatbot, #12 Multilingual, #15 Voice-Based Assistant) */}
        {tab === "Ask AI" && (
          <div className="chat-shell">
            <div className="chat-header">
              <div>
                <h1>AI Security Copilot</h1>
                <p className="subtext">Guided protection for accounts, privacy settings &amp; security incidents</p>
              </div>
              <div className="chat-controls">
                <select
                  className="lang-select"
                  aria-label="Assistant language"
                  value={language}
                  onChange={e => setLanguage(e.target.value as SupportedLanguage)}
                >
                  {SUPPORTED_LANGUAGES.map(l => (
                    <option key={l.id} value={l.id}>{l.label}</option>
                  ))}
                </select>
                <button
                  type="button"
                  className={autoSpeak ? "voice-btn active" : "voice-btn"}
                  aria-label={autoSpeak ? "Disable automatic spoken replies" : "Enable automatic spoken replies"}
                  title={autoSpeak ? "Auto-speak ON" : "Auto-speak OFF"}
                  onClick={() => {
                    if (autoSpeak) {
                      stopSpeaking();
                    } else {
                      unlockAudioContext();
                    }
                    setAutoSpeak(prev => !prev);
                    showToast(!autoSpeak ? `Voice replies ON (${language})` : "Voice replies OFF");
                  }}
                >
                  {autoSpeak ? <Volume2 size={16} /> : <VolumeX size={16} />}
                  <span className="desktop-only">{autoSpeak ? "Voice On" : "Voice Off"}</span>
                </button>
                <button
                  type="button"
                  className="link-btn"
                  onClick={() => {
                    setHistorySubTab("chats");
                    setTab("History");
                  }}
                >
                  <History size={15} />
                  <span>({chatHistory.length})</span>
                </button>
              </div>
            </div>

            <div className="copilot-mode-bar" role="tablist" aria-label="Security Copilot focus mode">
              {(
                [
                  { id: "general", label: "All Guidance" },
                  { id: "account_protection", label: "Account Protection" },
                  { id: "privacy_settings", label: "Privacy Settings" },
                  { id: "security_incident", label: "Incident Recovery" }
                ] as const
              ).map(m => (
                <button
                  key={m.id}
                  type="button"
                  role="tab"
                  aria-selected={copilotMode === m.id}
                  className={copilotMode === m.id ? "dashboard-filter-btn active" : "dashboard-filter-btn"}
                  onClick={() => setCopilotMode(m.id)}
                >
                  {m.label}
                </button>
              ))}
            </div>

            <div className="chat-feed" aria-live="polite">
              {messages.map(msg => (
                <div key={msg.id} className={`bubble-row ${msg.role}`}>
                  <div className={`chat-bubble ${msg.role}`}>
                    {msg.role === "error" && <strong className="bubble-label">Notice</strong>}
                    <p>{msg.text}</p>
                    {msg.role === "assistant" && msg.sources && msg.sources.length > 0 && (
                      <div className="copilot-sources-row" aria-label="Cited knowledge base sources">
                        {msg.sources.map((src, idx) => (
                          <button
                            key={src.id}
                            type="button"
                            className="copilot-source-tag"
                            onClick={() => {
                              setActiveTool("knowledge_base");
                              setTab("Tools");
                            }}
                          >
                            <BookOpen size={11} />
                            <span>[{idx + 1}] {src.title}</span>
                          </button>
                        ))}
                      </div>
                    )}
                    {msg.role === "assistant" && (
                      <button
                        type="button"
                        className="bubble-audio-btn"
                        aria-label={speakingMsgId === msg.id ? "Stop speaking reply" : "Listen to reply aloud"}
                        onClick={() => speakText(msg.text, msg.id, msg.language)}
                      >
                        {speakingMsgId === msg.id ? <VolumeX size={13} /> : <Volume2 size={13} />}
                        <span>
                          {ttsLoadingMsgId === msg.id
                            ? "Loading..."
                            : speakingMsgId === msg.id
                              ? "Stop"
                              : `Listen${msg.language && msg.language !== "English" ? ` (${msg.language})` : ""}`}
                        </span>
                      </button>
                    )}
                  </div>
                </div>
              ))}
              {chatBusy && (
                <div className="bubble-row assistant">
                  <div className="chat-bubble assistant">
                    <p className="subtext">Thinking in {language}...</p>
                  </div>
                </div>
              )}
              <div ref={chatEndRef} />
            </div>

            <div className="chat-suggestions" aria-label="Suggested questions">
              {quickPrompts.map(q => (
                <button
                  key={q}
                  type="button"
                  className="suggestion-btn"
                  disabled={chatBusy}
                  onClick={() => sendChatMessage(q)}
                >
                  {q}
                </button>
              ))}
            </div>

            <form className="chat-composer" onSubmit={handleChatSubmit}>
              <button
                type="button"
                className={voiceListening ? "mic-btn listening" : "mic-btn"}
                aria-label={voiceListening ? "Stop and send voice input" : `Ask with voice (${language})`}
                title={voiceListening ? "Recording... tap to send" : `Speak in ${language}`}
                onClick={toggleVoiceInput}
                disabled={chatBusy || voiceTranscribing}
              >
                {voiceListening ? <MicOff size={18} /> : <Mic size={18} />}
              </button>
              <input
                value={chatInput}
                onChange={e => setChatInput(e.target.value)}
                placeholder={
                  voiceTranscribing
                    ? `Transcribing ${language} voice...`
                    : voiceListening
                      ? `Recording ${language} — tap mic to send...`
                      : `Ask in ${language} or tap mic...`
                }
                aria-label="Ask a privacy question"
              />
              <button type="submit" className="send-btn" aria-label="Send message" disabled={chatBusy || voiceTranscribing}>
                <Send size={18} />
              </button>
            </form>
          </div>
        )}

        {/* PROFILE VIEW (LOGIN, ACCOUNT, PREFERENCES, ALERTS, REPORTS) */}
        {tab === "Profile" && (
          <div className="screen-stack">
            <section className="app-card profile-hero">
              <div className="profile-top">
                <div className="profile-avatar">
                  {authUser?.photoURL ? (
                    <img src={authUser.photoURL} alt={profile.name} referrerPolicy="no-referrer" />
                  ) : (
                    getInitials(profile.name)
                  )}
                </div>
                <div className="profile-copy">
                  <h1>{profile.name}</h1>
                  <p className="subtext">{profile.email}</p>
                  <p className="meta-line">
                    <span>{profile.workspace}</span>
                    <span aria-hidden="true">·</span>
                    <span>{authUser ? "Google account synced" : "Guest workspace"}</span>
                  </p>
                </div>
                <button type="button" className="secondary-btn profile-edit-btn" onClick={openProfileSheet}>
                  <Pencil size={15} />
                  <span>Edit</span>
                </button>
              </div>

              {/* Real Google Sign-In / Sign-Out Action */}
              <div className="auth-panel">
                {authUser ? (
                  <div className="auth-panel-row">
                    <div>
                      <strong>Signed in with Google</strong>
                      <p className="subtext">Your Vault, Scan History, and AI Chat History sync privately to your account.</p>
                    </div>
                    <button type="button" className="secondary-btn" onClick={handleSignOut} disabled={authBusy}>
                      <LogOut size={16} />
                      <span>{authBusy ? "Signing out..." : "Sign out"}</span>
                    </button>
                  </div>
                ) : (
                  <div className="auth-panel-row">
                    <div>
                      <strong>Sign in to sync your account</strong>
                      <p className="subtext">Log in with Google to save your Vault, Privacy Scan History, and AI Chat History across sessions.</p>
                    </div>
                    <button type="button" className="primary-btn" onClick={handleGoogleLogin} disabled={authBusy}>
                      <LogIn size={16} />
                      <span>{authBusy ? "Signing in..." : "Sign in with Google"}</span>
                    </button>
                  </div>
                )}
              </div>

              <div className="profile-goal">
                <span className="subtext">Privacy focus</span>
                <strong>{profile.goal}</strong>
              </div>

              <div className="profile-stats">
                <div className="profile-stat">
                  <strong className="tabular">{privacyHealth}</strong>
                  <span>Privacy score</span>
                </div>
                <div className="profile-stat">
                  <strong className="tabular">{inventory.length}</strong>
                  <span>Vault records</span>
                </div>
                <div className="profile-stat">
                  <strong className="tabular">{totalHistoryCount}</strong>
                  <span>History logs</span>
                </div>
              </div>
            </section>

            <section className="app-card">
              <div className="card-header">
                <div>
                  <h2>Settings · Language, Theme &amp; Privacy</h2>
                  <p className="subtext">Customize appearance, multilingual voice &amp; privacy alerts</p>
                </div>
              </div>
              <div className="pref-list">
                <div className="switch-row pref-row">
                  <div>
                    <strong>Appearance theme</strong>
                    <span className="subtext">Switch between dark and light interface surfaces</span>
                  </div>
                  <div className="theme-segmented" role="group" aria-label="Appearance theme">
                    <button
                      type="button"
                      className={theme === "dark" ? "theme-seg-btn active" : "theme-seg-btn"}
                      onClick={() => {
                        setTheme("dark");
                        showToast("Dark theme enabled");
                      }}
                    >
                      <Moon size={14} /> Dark
                    </button>
                    <button
                      type="button"
                      className={theme === "light" ? "theme-seg-btn active" : "theme-seg-btn"}
                      onClick={() => {
                        setTheme("light");
                        showToast("Light theme enabled");
                      }}
                    >
                      <Sun size={14} /> Light
                    </button>
                  </div>
                </div>
                <div className="switch-row pref-row">
                  <div>
                    <strong>App &amp; AI Assistant language</strong>
                    <span className="subtext">All 22 Indian languages + English, Spanish &amp; French (chat, voice &amp; tools)</span>
                  </div>
                  <select
                    className="lang-select"
                    aria-label="App and AI Assistant language"
                    value={language}
                    onChange={e => {
                      const nextLang = e.target.value as SupportedLanguage;
                      setLanguage(nextLang);
                      showToast(`Language set to ${nextLang}`);
                    }}
                  >
                    {SUPPORTED_LANGUAGES.map(l => (
                      <option key={l.id} value={l.id}>{l.label}</option>
                    ))}
                  </select>
                </div>
                <label className="switch-row pref-row">
                  <div>
                    <strong>Permission review reminders</strong>
                    <span className="subtext">Highlight vault entries awaiting a protection check</span>
                  </div>
                  <input
                    type="checkbox"
                    checked={profile.reviewReminders}
                    onChange={() => toggleProfilePref("reviewReminders")}
                  />
                </label>
                <label className="switch-row pref-row">
                  <div>
                    <strong>Weekly privacy scan nudge</strong>
                    <span className="subtext">Remind me to recalculate my score after adding apps</span>
                  </div>
                  <input
                    type="checkbox"
                    checked={profile.weeklyScanNudge}
                    onChange={() => toggleProfilePref("weeklyScanNudge")}
                  />
                </label>
                <label className="switch-row pref-row">
                  <div>
                    <strong>Strict sharing alerts</strong>
                    <span className="subtext">Flag external services with missing MFA notes first</span>
                  </div>
                  <input
                    type="checkbox"
                    checked={profile.strictSharingAlerts}
                    onChange={() => toggleProfilePref("strictSharingAlerts")}
                  />
                </label>
              </div>
            </section>

            <div className="desktop-split">
              <section className="app-card">
                <div className="card-header">
                  <div>
                    <h2>Attention needed</h2>
                    <p className="subtext">Records awaiting a protection check</p>
                  </div>
                  <span className="meta-line tabular">{reviewItems.length} open</span>
                </div>
                {reviewItems.length === 0 ? (
                  <p className="subtext">All vault records have a reviewed protection note.</p>
                ) : (
                  <div className="compact-list">
                    {reviewItems.map(item => (
                      <button key={item.id} type="button" className="vault-row compact" onClick={() => openEditSheet(item)}>
                        <span className="row-icon amber"><AlertTriangle size={18} /></span>
                        <div className="row-body">
                          <strong>{item.service}</strong>
                          <span className="meta-line">
                            <span>{item.category}</span>
                            <span aria-hidden="true">·</span>
                            <span className="tone-text high">{item.protection}</span>
                          </span>
                        </div>
                        <ChevronRight size={16} className="chevron" />
                      </button>
                    ))}
                  </div>
                )}
              </section>

              <section className="app-card">
                <div className="card-header">
                  <div>
                    <h2>Reports & exports</h2>
                    <p className="subtext">Save a copy of your privacy summary</p>
                  </div>
                </div>
                <div className="tap-list">
                  <button type="button" className="vault-row compact" onClick={() => setTab("History")}>
                    <span className="row-icon"><History size={18} /></span>
                    <div className="row-body">
                      <strong>View scan & chat history</strong>
                      <span className="subtext tabular">
                        {scanHistory.length} scan(s) · {chatHistory.length} AI answer(s)
                      </span>
                    </div>
                    <ChevronRight size={16} className="chevron" />
                  </button>

                  <button type="button" className="vault-row compact" onClick={exportPdfReport}>
                    <span className="row-icon"><FileText size={18} /></span>
                    <div className="row-body">
                      <strong>Download PDF report</strong>
                      <span className="subtext">
                        {assessment ? `Latest risk: ${assessment.score}/100 (${assessment.level})` : "Includes privacy score and vault records"}
                      </span>
                    </div>
                    <Download size={16} className="chevron" />
                  </button>

                  <button type="button" className="vault-row compact" onClick={exportJsonReport}>
                    <span className="row-icon"><Download size={18} /></span>
                    <div className="row-body">
                      <strong>Download JSON summary</strong>
                      <span className="subtext tabular">{inventory.length} records & history included</span>
                    </div>
                    <ArrowUpRight size={16} className="chevron" />
                  </button>

                  <button type="button" className="vault-row compact" onClick={() => setTab("Admin")}>
                    <span className="row-icon"><Building2 size={18} /></span>
                    <div className="row-body">
                      <strong>Organization Admin Dashboard</strong>
                      <span className="subtext">Manage team roles, risk overview & security incidents</span>
                    </div>
                    <ChevronRight size={16} className="chevron" />
                  </button>

                  <button type="button" className="vault-row compact" onClick={resetChecklist}>
                    <span className="row-icon"><RotateCcw size={18} /></span>
                    <div className="row-body">
                      <strong>Reset action checklist</strong>
                      <span className="subtext tabular">{completedSteps.length} completed step(s)</span>
                    </div>
                    <ChevronRight size={16} className="chevron" />
                  </button>
                </div>
              </section>
            </div>

            {/* External API Configuration & Privacy Safeguards Transparency */}
            <section className="app-card form-stack">
              <div className="card-header" style={{ marginBottom: 0 }}>
                <div>
                  <h2>Platform Integrations &amp; Privacy Controls</h2>
                  <p className="subtext">Transparent overview of local-only engines vs server-side external API configuration</p>
                </div>
              </div>
              <div className="tool-result-list">
                <div className="tool-result-item">
                  <div className="factor-head">
                    <strong>Gemini AI Backend (Copilot, RAG Synthesis, Voice &amp; Quizzes)</strong>
                    <span className={systemCapabilities?.geminiConfigured ? "tone-text low" : "tone-text moderate"}>
                      {systemCapabilities?.geminiConfigured ? "Configured on server" : "Requires GEMINI_API_KEY"}
                    </span>
                  </div>
                  <p className="subtext">All AI calls proxy securely through the Express backend with rate limiting — keys never reach the browser.</p>
                </div>
                <div className="tool-result-item">
                  <div className="factor-head">
                    <strong>Have I Been Pwned Live Breach API (Optional)</strong>
                    <span className={systemCapabilities?.hibpConfigured ? "tone-text low" : "tone-text moderate"}>
                      {systemCapabilities?.hibpConfigured ? "Configured (Consent-gated)" : "Local advisory mode (set HIBP_API_KEY for live lookup)"}
                    </span>
                  </div>
                  <p className="subtext">External breach lookups and live URL header probes only run when you explicitly check the consent box.</p>
                </div>
                <div className="tool-result-item">
                  <div className="factor-head">
                    <strong>Local-Only Engines &amp; Offline PWA Storage</strong>
                    <span className="tone-text low">100% Local · Works Offline</span>
                  </div>
                  <p className="subtext">Password strength checking, AES-256-GCM vault encryption, Privacy Audit checklist, offline quizzes, and cached Knowledge Base guides run without uploading raw secrets.</p>
                </div>
              </div>
            </section>

            {/* Feature 6: Zero-Trust Authentication (MFA, Step-Up Re-Auth, Sessions) */}
            <ZeroTrustPanel
              signedIn={Boolean(authUser)}
              mfaVerified={mfaVerified}
              sessions={sessions}
              currentSessionId={currentSessionId}
              onVerifyMfa={handleVerifyMfa}
              onStepUpReauth={handleStepUpReauth}
              onRevokeSession={handleRevokeSession}
            />

            {/* Features 10 & 13: Real-Time Alerts & Security Audit Logs */}
            <AlertsAndAuditPanel
              alerts={alerts}
              auditLogs={auditLogs}
              riskThreshold={riskThreshold}
              onChangeThreshold={next => {
                setRiskThreshold(next);
                recordAudit("Risk Threshold Updated", "Configuration", `Alert threshold set to ${next}/100`, "success");
              }}
              onAcknowledgeAlert={handleAcknowledgeAlert}
              onAcknowledgeAllAlerts={handleAcknowledgeAllAlerts}
              onToast={showToast}
            />

            <section className="app-card">
              <div className="card-header">
                <div>
                  <h2>Safety & storage policy</h2>
                  <p className="subtext">How PrivacyShield protects your workspace</p>
                </div>
              </div>
              <div className="policy-grid">
                <div className="policy-item">
                  <LockKeyhole size={18} />
                  <div>
                    <strong>Synthetic entries & zero-storage passwords</strong>
                    <p className="subtext">Password strength checks run locally in your browser; plaintext passwords are never saved or transmitted.</p>
                  </div>
                </div>
                <div className="policy-item">
                  <FolderLock size={18} />
                  <div>
                    <strong>Encrypted private account storage</strong>
                    <p className="subtext">Optional AES-256-GCM field encryption protects sensitive vault notes before storage under your private Firebase account.</p>
                  </div>
                </div>
              </div>
              <div style={{ marginTop: "14px" }}>
                <PWAInstallButton />
              </div>
            </section>
          </div>
        )}

        {/* Feature 15: ADMIN & ORGANIZATION SECURITY DASHBOARD */}
        {tab === "Admin" && (
          <AdminOrgDashboard
            isAdmin={isAdmin}
            members={orgMembers}
            incidents={orgIncidents}
            onAddMember={handleAddOrgMember}
            onToggleMemberRole={handleToggleOrgMemberRole}
            onToggleMemberStatus={handleToggleOrgMemberStatus}
            onDeleteMember={handleDeleteOrgMember}
            onAddIncident={handleAddOrgIncident}
            onAdvanceIncidentStatus={handleAdvanceOrgIncidentStatus}
          />
        )}
        </main>
      </div>

      <OfflineIndicator />

      {/* Mobile Bottom Tab Bar */}
      <nav className="bottom-nav" aria-label="Mobile navigation">
        {mobileNavItems.map(item => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              className={active ? "bottom-tab active" : "bottom-tab"}
              onClick={() => setTab(item.id)}
              aria-current={active ? "page" : undefined}
            >
              <Icon size={21} strokeWidth={active ? 2.3 : 1.9} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Slide-Up Bottom Sheet: Add / Edit Inventory Record */}
      {sheetOpen && (
        <div className="sheet-backdrop" onClick={() => setSheetOpen(false)}>
          <form className="bottom-sheet" onClick={e => e.stopPropagation()} onSubmit={saveItem}>
            <div className="sheet-handle" aria-hidden="true" />
            <div className="sheet-head">
              <div>
                <h3>{editingId ? "Edit vault record" : "Add vault record"}</h3>
                <p className="subtext">Use generic labels rather than real sensitive details.</p>
              </div>
              <button type="button" className="icon-touch-btn" aria-label="Close" onClick={() => setSheetOpen(false)}>
                <X size={20} />
              </button>
            </div>

            <div className="sheet-body">
              <label className="field">
                <span>Data category</span>
                <select value={form.category} onChange={e => setForm({ ...form, category: e.target.value })}>
                  <option>Contact information</option>
                  <option>Location preference</option>
                  <option>Profile details</option>
                  <option>Purchase preference</option>
                  <option>Device information</option>
                  <option>Other</option>
                </select>
              </label>

              <label className="field">
                <span>Service name</span>
                <input
                  required
                  maxLength={150}
                  value={form.service}
                  onChange={e => setForm({ ...form, service: e.target.value })}
                  placeholder="Example: Sample shopping app"
                />
              </label>

              <label className="field">
                <span>Purpose</span>
                <input
                  required
                  maxLength={300}
                  value={form.purpose}
                  onChange={e => setForm({ ...form, purpose: e.target.value })}
                  placeholder="Example: Order updates"
                />
              </label>

              <label className="field">
                <span>Protection status</span>
                <select value={form.protection} onChange={e => setForm({ ...form, protection: e.target.value })}>
                  <option>Not reviewed</option>
                  <option>MFA enabled</option>
                  <option>Permission review needed</option>
                  <option>Visibility limited</option>
                  <option>Not applicable</option>
                </select>
              </label>

              <label className="switch-row">
                <span>Shared with this service</span>
                <input
                  type="checkbox"
                  checked={form.shared}
                  onChange={e => setForm({ ...form, shared: e.target.checked })}
                />
              </label>

              <label className="switch-row">
                <div>
                  <span>Encrypt purpose field (AES-256-GCM)</span>
                  <span className="subtext" style={{ display: "block" }}>
                    {vaultPassphrase ? "Vault key unlocked — ready to encrypt" : "Unlock Vault passphrase first to enable"}
                  </span>
                </div>
                <input
                  type="checkbox"
                  checked={form.encryptPurpose}
                  disabled={!vaultPassphrase}
                  onChange={e => setForm({ ...form, encryptPurpose: e.target.checked })}
                />
              </label>
            </div>

            <div className="sheet-footer">
              {editingId && (
                <button
                  type="button"
                  className="danger-btn"
                  onClick={() => deleteItem(editingId)}
                >
                  <Trash2 size={16} />
                  <span>Delete</span>
                </button>
              )}
              <button type="submit" className="primary-btn flex-1" disabled={savingItem}>
                {savingItem ? "Saving..." : editingId ? "Update Record" : "Save Record"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Slide-Up Bottom Sheet: Privacy Alerts */}
      {alertsSheetOpen && (
        <div className="sheet-backdrop" onClick={() => setAlertsSheetOpen(false)}>
          <div className="bottom-sheet" onClick={e => e.stopPropagation()}>
            <div className="sheet-handle" aria-hidden="true" />
            <div className="sheet-head">
              <div>
                <h3>Security & Privacy Alerts</h3>
                <p className="subtext">
                  {totalAlertBadge > 0
                    ? `${openAlerts.length} security alert(s) · ${reviewItems.length} vault record(s) awaiting review.`
                    : "No open security alerts or pending reviews."}
                </p>
              </div>
              <button type="button" className="icon-touch-btn" aria-label="Close alerts" onClick={() => setAlertsSheetOpen(false)}>
                <X size={20} />
              </button>
            </div>

            <div className="sheet-body">
              {openAlerts.length > 0 && (
                <div className="tool-result-list">
                  <div className="factor-head" style={{ marginBottom: "4px" }}>
                    <span className="subtext">{openAlerts.length} open security alert(s)</span>
                    <button
                      type="button"
                      className="secondary-btn compact-btn"
                      onClick={handleAcknowledgeAllAlerts}
                    >
                      <Check size={14} /> Dismiss All ({openAlerts.length})
                    </button>
                  </div>
                  {openAlerts.map(alert => (
                    <div key={alert.id} className="tool-result-item">
                      <div className="factor-head">
                        <strong>{alert.title}</strong>
                        <span className={`tone-text ${riskTone(alert.severity)}`}>{alert.severity}</span>
                      </div>
                      <p className="subtext">{alert.detail}</p>
                      <button
                        type="button"
                        className="link-btn compact-link"
                        onClick={() => handleAcknowledgeAlert(alert.id)}
                      >
                        <Check size={14} /> Acknowledge
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {reviewItems.length === 0 && openAlerts.length === 0 ? (
                <p className="subtext">You are all caught up.</p>
              ) : (
                reviewItems.map(item => (
                  <button key={item.id} type="button" className="vault-row compact" onClick={() => openEditSheet(item)}>
                    <span className="row-icon amber"><AlertTriangle size={18} /></span>
                    <div className="row-body">
                      <strong>{item.service}</strong>
                      <span className="meta-line">
                        <span>{item.category}</span>
                        <span aria-hidden="true">·</span>
                        <span className="tone-text high">{item.protection}</span>
                      </span>
                    </div>
                    <ChevronRight size={16} className="chevron" />
                  </button>
                ))
              )}
            </div>

            <div className="sheet-footer">
              <button
                type="button"
                className="secondary-btn flex-1"
                onClick={() => {
                  setAlertsSheetOpen(false);
                  setTab("Profile");
                }}
              >
                Audit & Settings
              </button>
              <button
                type="button"
                className="primary-btn flex-1"
                onClick={() => {
                  setAlertsSheetOpen(false);
                  setVaultFilter("review");
                  setTab("Vault");
                }}
              >
                Open Vault
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Slide-Up Bottom Sheet: Edit Profile */}
      {profileSheetOpen && (
        <div className="sheet-backdrop" onClick={() => setProfileSheetOpen(false)}>
          <form className="bottom-sheet" onClick={e => e.stopPropagation()} onSubmit={saveProfile}>
            <div className="sheet-handle" aria-hidden="true" />
            <div className="sheet-head">
              <div>
                <h3>Edit profile</h3>
                <p className="subtext">
                  {authUser ? "Synced to your private Firebase profile." : "Saved locally in your browser."}
                </p>
              </div>
              <button type="button" className="icon-touch-btn" aria-label="Close profile editor" onClick={() => setProfileSheetOpen(false)}>
                <X size={20} />
              </button>
            </div>

            <div className="sheet-body">
              <label className="field">
                <span>Display name</span>
                <input
                  required
                  maxLength={100}
                  value={profileDraft.name}
                  onChange={e => setProfileDraft({ ...profileDraft, name: e.target.value })}
                  placeholder="Example: Alex Rivera"
                />
              </label>

              <label className="field">
                <span>Contact email</span>
                <input
                  type="email"
                  maxLength={200}
                  value={profileDraft.email}
                  onChange={e => setProfileDraft({ ...profileDraft, email: e.target.value })}
                  placeholder="demo.user@example.com"
                />
              </label>

              <label className="field">
                <span>Workspace label</span>
                <input
                  maxLength={100}
                  value={profileDraft.workspace}
                  onChange={e => setProfileDraft({ ...profileDraft, workspace: e.target.value })}
                  placeholder="Personal workspace"
                />
              </label>

              <label className="field">
                <span>Primary privacy focus</span>
                <select
                  value={profileDraft.goal}
                  onChange={e => setProfileDraft({ ...profileDraft, goal: e.target.value })}
                >
                  <option>Reduce unnecessary app data sharing</option>
                  <option>Enable MFA on all key accounts</option>
                  <option>Audit location and device permissions</option>
                  <option>Minimize public profile exposure</option>
                </select>
              </label>
            </div>

            <div className="sheet-footer">
              <button type="button" className="secondary-btn" onClick={() => setProfileSheetOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="primary-btn flex-1">
                Save Profile
              </button>
            </div>
          </form>
        </div>
      )}

      {toastMessage && (
        <div className="toast" role="status">
          {toastMessage}
        </div>
      )}
    </div>
  );
}

function ScoreRing({ value, label, tone, invert = false }: { value: number; label: string; tone: string; invert?: boolean }) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, value));
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="score-ring-wrap">
      <svg viewBox="0 0 124 124" className="score-ring" aria-hidden="true">
        <circle className="ring-track" cx="62" cy="62" r={radius} />
        <circle
          className={`ring-fill ${invert ? tone : "teal"}`}
          cx="62"
          cy="62"
          r={radius}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="ring-center">
        <strong className="tabular">{clamped}</strong>
        <span>{label}</span>
      </div>
    </div>
  );
}