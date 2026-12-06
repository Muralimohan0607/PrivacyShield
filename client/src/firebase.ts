import { initializeApp } from "firebase/app";
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  reauthenticateWithPopup,
  signOut,
  onAuthStateChanged,
  type User
} from "firebase/auth";
import {
  getFirestore,
  doc,
  collection,
  getDoc,
  getDocFromServer,
  getDocs,
  setDoc,
  updateDoc,
  deleteDoc,
  query,
  where,
  limit,
  serverTimestamp,
  Timestamp
} from "firebase/firestore";
import firebaseConfig from "../../firebase-applet-config.json";

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: "select_account" });

export const BOOTSTRAPPED_ADMIN_EMAIL = "muralimuralimohan11@gmail.com";

export function isBootstrappedAdmin(user: User | null): boolean {
  return Boolean(
    user &&
      user.emailVerified &&
      user.email?.toLowerCase() === BOOTSTRAPPED_ADMIN_EMAIL
  );
}

export enum OperationType {
  CREATE = "create",
  UPDATE = "update",
  DELETE = "delete",
  LIST = "list",
  GET = "get",
  WRITE = "write"
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map(provider => ({
          providerId: provider.providerId,
          email: provider.email
        })) || []
    },
    operationType,
    path
  };
  console.error("Firestore Error: ", JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  if (typeof window === "undefined") return;
  try {
    await getDocFromServer(doc(db, "test", "connection"));
  } catch (error) {
    if (error instanceof Error && error.message.includes("the client is offline")) {
      console.error("Please check your Firebase configuration.");
    }
  }
}
testConnection();

export type RiskLevel = "Low" | "Moderate" | "High" | "Critical";

export type CloudProfile = {
  name: string;
  email: string;
  workspace: string;
  goal: string;
  reviewReminders: boolean;
  weeklyScanNudge: boolean;
  strictSharingAlerts: boolean;
  completedSteps: string[];
};

export type CloudInventoryItem = {
  id: string;
  category: string;
  service: string;
  purpose: string;
  shared: boolean;
  protection: string;
  encrypted?: boolean;
  createdAt: string;
  sortMs?: number;
};

export type CloudAssessment = {
  id: string;
  score: number;
  level: RiskLevel;
  inventoryCount: number;
  createdAt: string;
  factors: { name: string; score: number; explanation: string }[];
  recommendations: string[];
};

export type CloudChatHistoryEntry = {
  id: string;
  question: string;
  answer: string;
  riskLevel: RiskLevel;
  createdAt: string;
};

export type CloudSession = {
  id: string;
  device: string;
  browser: string;
  status: "active" | "revoked";
  mfaVerified: boolean;
  createdAt: string;
};

export type CloudAlert = {
  id: string;
  severity: RiskLevel;
  category: string;
  title: string;
  detail: string;
  acknowledged: boolean;
  createdAt: string;
};

export type CloudAuditLog = {
  id: string;
  action: string;
  category: string;
  detail: string;
  device: string;
  status: "success" | "warning" | "blocked";
  createdAt: string;
};

export type CloudOrgMember = {
  id: string;
  name: string;
  email: string;
  role: "Admin" | "Analyst" | "Member";
  department: string;
  mfaEnabled: boolean;
  riskScore: number;
  status: "Active" | "Suspended";
  createdAt: string;
};

export type CloudOrgIncident = {
  id: string;
  title: string;
  severity: RiskLevel;
  status: "Open" | "Investigating" | "Resolved";
  reportedBy: string;
  summary: string;
  createdAt: string;
};

const clampStr = (val: string, max: number, fallback: string) => {
  const trimmed = (val || "").trim();
  return (trimmed || fallback).slice(0, max);
};

const toIso = (value: unknown): string => {
  if (value instanceof Timestamp) return value.toDate().toISOString();
  if (typeof value === "string" && value) return value;
  return new Date().toISOString();
};

const toMs = (value: unknown): number => {
  if (value instanceof Timestamp) return value.toMillis();
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? 0 : parsed;
  }
  return 0;
};

const normalizeRiskLevel = (level: string): RiskLevel => {
  if (level === "Low" || level === "Moderate" || level === "High" || level === "Critical") {
    return level;
  }
  return "Moderate";
};

const safeDocId = (raw?: string) => {
  const cleaned = (raw || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 128);
  return cleaned || crypto.randomUUID();
};

export async function signInWithGoogle() {
  return signInWithPopup(auth, googleProvider);
}

export async function reauthenticateWithGoogle() {
  if (!auth.currentUser) {
    throw new Error("No signed-in user to re-authenticate.");
  }
  return reauthenticateWithPopup(auth.currentUser, googleProvider);
}

export function formatAuthError(error: unknown): string {
  const err = error as { code?: string; message?: string };
  const code = err?.code || "";
  switch (code) {
    case "auth/popup-blocked":
      return "Your browser blocked the Google sign-in popup. Allow popups for this site and tap Continue with Google again.";
    case "auth/popup-closed-by-user":
      return "Sign-in window was closed before finishing. Tap Continue with Google to try again.";
    case "auth/cancelled-popup-request":
      return "Another sign-in popup was already open. Tap Continue with Google once to sign in.";
    case "auth/unauthorized-domain":
      return `This domain (${typeof window !== "undefined" ? window.location.hostname : "app"}) is not authorized in Firebase Auth yet. Add it in Firebase Console → Authentication → Settings → Authorized domains, or continue as Guest.`;
    case "auth/network-request-failed":
      return "Network error while contacting Google Sign-In. Please check your connection and try again.";
    case "auth/operation-not-allowed":
      return "Google Sign-In is not enabled for this Firebase project yet.";
    default:
      return code
        ? `Could not complete Google sign-in (${code}). Please try again or continue as Guest.`
        : "Could not complete Google sign-in. Please allow popups and try again.";
  }
}

export async function signOutUser() {
  return signOut(auth);
}

export function subscribeAuth(callback: (user: User | null) => void) {
  return onAuthStateChanged(auth, callback);
}

export async function ensureUserProfile(user: User, fallback: CloudProfile): Promise<CloudProfile> {
  const path = `users/${user.uid}`;
  const ref = doc(db, "users", user.uid);
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      const data = snap.data();
      return {
        name: typeof data.name === "string" ? data.name : fallback.name,
        email: typeof data.email === "string" ? data.email : user.email || fallback.email,
        workspace: typeof data.workspace === "string" ? data.workspace : fallback.workspace,
        goal: typeof data.goal === "string" ? data.goal : fallback.goal,
        reviewReminders: typeof data.reviewReminders === "boolean" ? data.reviewReminders : true,
        weeklyScanNudge: typeof data.weeklyScanNudge === "boolean" ? data.weeklyScanNudge : true,
        strictSharingAlerts: typeof data.strictSharingAlerts === "boolean" ? data.strictSharingAlerts : false,
        completedSteps: Array.isArray(data.completedSteps)
          ? data.completedSteps.filter((x): x is string => typeof x === "string").slice(0, 20)
          : []
      };
    }

    const initial: CloudProfile = {
      name: clampStr(user.displayName || fallback.name, 100, "Demo User"),
      email: clampStr(user.email || fallback.email, 200, "demo.user@example.com"),
      workspace: clampStr(fallback.workspace, 100, "Personal workspace"),
      goal: clampStr(fallback.goal, 200, "Reduce unnecessary app data sharing"),
      reviewReminders: Boolean(fallback.reviewReminders),
      weeklyScanNudge: Boolean(fallback.weeklyScanNudge),
      strictSharingAlerts: Boolean(fallback.strictSharingAlerts),
      completedSteps: fallback.completedSteps.slice(0, 20).map(s => s.slice(0, 300))
    };

    await setDoc(ref, {
      ownerId: user.uid,
      ...initial,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp()
    });
    return initial;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function saveUserProfileDetails(
  uid: string,
  details: { name: string; email: string; workspace: string; goal: string }
) {
  const path = `users/${uid}`;
  try {
    await updateDoc(doc(db, "users", uid), {
      name: clampStr(details.name, 100, "Demo User"),
      email: clampStr(details.email, 200, "demo.user@example.com"),
      workspace: clampStr(details.workspace, 100, "Personal workspace"),
      goal: clampStr(details.goal, 200, "Reduce unnecessary app data sharing"),
      updatedAt: serverTimestamp()
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function saveUserPreferences(
  uid: string,
  prefs: { reviewReminders: boolean; weeklyScanNudge: boolean; strictSharingAlerts: boolean }
) {
  const path = `users/${uid}`;
  try {
    await updateDoc(doc(db, "users", uid), {
      reviewReminders: Boolean(prefs.reviewReminders),
      weeklyScanNudge: Boolean(prefs.weeklyScanNudge),
      strictSharingAlerts: Boolean(prefs.strictSharingAlerts),
      updatedAt: serverTimestamp()
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function saveUserCompletedSteps(uid: string, steps: string[]) {
  const path = `users/${uid}`;
  const bounded = steps
    .filter(s => typeof s === "string" && s.trim().length > 0)
    .slice(0, 20)
    .map(s => s.slice(0, 300));
  try {
    await updateDoc(doc(db, "users", uid), {
      completedSteps: bounded,
      updatedAt: serverTimestamp()
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

/* ---- Inventory ---- */
export async function listUserInventory(uid: string): Promise<CloudInventoryItem[]> {
  const path = `users/${uid}/inventory`;
  try {
    const q = query(collection(db, "users", uid, "inventory"), where("ownerId", "==", uid), limit(50));
    const snap = await getDocs(q);
    const items: CloudInventoryItem[] = snap.docs.map(d => {
      const data = d.data();
      return {
        id: d.id,
        category: String(data.category || "Other"),
        service: String(data.service || "Untitled service"),
        purpose: String(data.purpose || ""),
        shared: Boolean(data.shared),
        protection: String(data.protection || "Not reviewed"),
        encrypted: Boolean(data.encrypted),
        createdAt: String(data.createdDate || toIso(data.createdAt).slice(0, 10)),
        sortMs: toMs(data.createdAt)
      };
    });
    return items.sort((a, b) => (b.sortMs || 0) - (a.sortMs || 0));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createUserInventoryItem(
  uid: string,
  item: {
    id: string;
    category: string;
    service: string;
    purpose: string;
    shared: boolean;
    protection: string;
    encrypted?: boolean;
    createdAt: string;
  }
): Promise<CloudInventoryItem> {
  const safeId = safeDocId(item.id);
  const path = `users/${uid}/inventory/${safeId}`;
  const normalizedDate = clampStr(item.createdAt, 20, new Date().toISOString().slice(0, 10));
  const payload = {
    ownerId: uid,
    category: clampStr(item.category, 100, "Other"),
    service: clampStr(item.service, 150, "Service"),
    purpose: clampStr(item.purpose, 1200, "Account use"),
    shared: Boolean(item.shared),
    protection: clampStr(item.protection, 100, "Not reviewed"),
    encrypted: Boolean(item.encrypted),
    createdDate: normalizedDate,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "users", uid, "inventory", safeId), payload);
    return {
      id: safeId,
      category: payload.category,
      service: payload.service,
      purpose: payload.purpose,
      shared: payload.shared,
      protection: payload.protection,
      encrypted: payload.encrypted,
      createdAt: payload.createdDate,
      sortMs: Date.now()
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateUserInventoryItem(
  uid: string,
  itemId: string,
  fields: {
    category: string;
    service: string;
    purpose: string;
    shared: boolean;
    protection: string;
    encrypted?: boolean;
  }
) {
  const path = `users/${uid}/inventory/${itemId}`;
  try {
    await updateDoc(doc(db, "users", uid, "inventory", itemId), {
      category: clampStr(fields.category, 100, "Other"),
      service: clampStr(fields.service, 150, "Service"),
      purpose: clampStr(fields.purpose, 1200, "Account use"),
      shared: Boolean(fields.shared),
      protection: clampStr(fields.protection, 100, "Not reviewed"),
      encrypted: Boolean(fields.encrypted),
      updatedAt: serverTimestamp()
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteUserInventoryItem(uid: string, itemId: string) {
  const path = `users/${uid}/inventory/${itemId}`;
  try {
    await deleteDoc(doc(db, "users", uid, "inventory", itemId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

/* ---- Assessment History ---- */
export async function listUserAssessments(uid: string): Promise<CloudAssessment[]> {
  const path = `users/${uid}/assessments`;
  try {
    const q = query(collection(db, "users", uid, "assessments"), where("ownerId", "==", uid), limit(30));
    const snap = await getDocs(q);
    const rows = snap.docs.map(d => {
      const data = d.data();
      return {
        id: d.id,
        score: typeof data.score === "number" ? data.score : 0,
        level: normalizeRiskLevel(String(data.level || "Moderate")),
        inventoryCount: typeof data.inventoryCount === "number" ? data.inventoryCount : 0,
        createdAt: toIso(data.createdAt),
        factors: Array.isArray(data.factors) ? data.factors : [],
        recommendations: Array.isArray(data.recommendations) ? data.recommendations : [],
        _ms: toMs(data.createdAt)
      };
    });
    return rows.sort((a, b) => b._ms - a._ms).map(({ _ms: _unused, ...rest }) => rest);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createUserAssessment(
  uid: string,
  assessment: {
    id: string;
    score: number;
    level: string;
    inventoryCount: number;
    factors: { name: string; score: number; explanation: string }[];
    recommendations: string[];
  }
): Promise<CloudAssessment> {
  const safeId = safeDocId(assessment.id);
  const path = `users/${uid}/assessments/${safeId}`;
  const factors = assessment.factors.slice(0, 10).map(f => ({
    name: clampStr(f.name, 100, "Factor"),
    score: Math.max(0, Math.min(100, Math.round(Number(f.score) || 0))),
    explanation: clampStr(f.explanation, 300, "")
  }));
  const recommendations = assessment.recommendations
    .filter(r => typeof r === "string" && r.trim().length > 0)
    .slice(0, 10)
    .map(r => r.slice(0, 400));

  const payload = {
    ownerId: uid,
    score: Math.max(0, Math.min(100, Math.round(Number(assessment.score) || 0))),
    level: normalizeRiskLevel(assessment.level),
    inventoryCount: Math.max(0, Math.min(500, Math.round(Number(assessment.inventoryCount) || 0))),
    factors: factors.length > 0 ? factors : [{ name: "Overview", score: 0, explanation: "No factors recorded." }],
    recommendations: recommendations.length > 0 ? recommendations : ["Review permissions periodically."],
    createdAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "users", uid, "assessments", safeId), payload);
    return {
      id: safeId,
      score: payload.score,
      level: payload.level,
      inventoryCount: payload.inventoryCount,
      factors: payload.factors,
      recommendations: payload.recommendations,
      createdAt: new Date().toISOString()
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function deleteUserAssessment(uid: string, assessmentId: string) {
  const path = `users/${uid}/assessments/${assessmentId}`;
  try {
    await deleteDoc(doc(db, "users", uid, "assessments", assessmentId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

/* ---- Chat History ---- */
export async function listUserChatHistory(uid: string): Promise<CloudChatHistoryEntry[]> {
  const path = `users/${uid}/chatHistory`;
  try {
    const q = query(collection(db, "users", uid, "chatHistory"), where("ownerId", "==", uid), limit(40));
    const snap = await getDocs(q);
    const rows = snap.docs.map(d => {
      const data = d.data();
      return {
        id: d.id,
        question: String(data.question || ""),
        answer: String(data.answer || ""),
        riskLevel: normalizeRiskLevel(String(data.riskLevel || "Moderate")),
        createdAt: toIso(data.createdAt),
        _ms: toMs(data.createdAt)
      };
    });
    return rows.sort((a, b) => b._ms - a._ms).map(({ _ms: _unused, ...rest }) => rest);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createUserChatHistoryEntry(
  uid: string,
  entry: { id: string; question: string; answer: string; riskLevel: string }
): Promise<CloudChatHistoryEntry> {
  const safeId = safeDocId(entry.id);
  const path = `users/${uid}/chatHistory/${safeId}`;
  const payload = {
    ownerId: uid,
    question: clampStr(entry.question, 1200, "Privacy question"),
    answer: clampStr(entry.answer, 8000, "No response"),
    riskLevel: normalizeRiskLevel(entry.riskLevel),
    createdAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "users", uid, "chatHistory", safeId), payload);
    return {
      id: safeId,
      question: payload.question,
      answer: payload.answer,
      riskLevel: payload.riskLevel,
      createdAt: new Date().toISOString()
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function deleteUserChatHistoryEntry(uid: string, messageId: string) {
  const path = `users/${uid}/chatHistory/${messageId}`;
  try {
    await deleteDoc(doc(db, "users", uid, "chatHistory", messageId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

/* ---- Zero-Trust Sessions ---- */
export async function listUserSessions(uid: string): Promise<CloudSession[]> {
  const path = `users/${uid}/sessions`;
  try {
    const q = query(collection(db, "users", uid, "sessions"), where("ownerId", "==", uid), limit(25));
    const snap = await getDocs(q);
    return snap.docs
      .map(d => {
        const data = d.data();
        return {
          id: d.id,
          device: String(data.device || "Web device"),
          browser: String(data.browser || "Browser"),
          status: (data.status === "revoked" ? "revoked" : "active") as "active" | "revoked",
          mfaVerified: Boolean(data.mfaVerified),
          createdAt: toIso(data.createdAt),
          _ms: toMs(data.createdAt)
        };
      })
      .sort((a, b) => b._ms - a._ms)
      .map(({ _ms: _unused, ...rest }) => rest);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createUserSession(
  uid: string,
  session: { id: string; device: string; browser: string; mfaVerified: boolean }
): Promise<CloudSession> {
  const safeId = safeDocId(session.id);
  const path = `users/${uid}/sessions/${safeId}`;
  const payload = {
    ownerId: uid,
    device: clampStr(session.device, 150, "Web device"),
    browser: clampStr(session.browser, 150, "Browser"),
    status: "active" as const,
    mfaVerified: Boolean(session.mfaVerified),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "users", uid, "sessions", safeId), payload);
    return {
      id: safeId,
      device: payload.device,
      browser: payload.browser,
      status: "active",
      mfaVerified: payload.mfaVerified,
      createdAt: new Date().toISOString()
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function revokeUserSession(uid: string, sessionId: string) {
  const path = `users/${uid}/sessions/${sessionId}`;
  try {
    await updateDoc(doc(db, "users", uid, "sessions", sessionId), {
      status: "revoked",
      updatedAt: serverTimestamp()
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function markSessionMfaVerified(uid: string, sessionId: string) {
  const path = `users/${uid}/sessions/${sessionId}`;
  try {
    await updateDoc(doc(db, "users", uid, "sessions", sessionId), {
      mfaVerified: true,
      updatedAt: serverTimestamp()
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

/* ---- Real-Time Security Alerts ---- */
export async function listUserAlerts(uid: string): Promise<CloudAlert[]> {
  const path = `users/${uid}/alerts`;
  try {
    const q = query(collection(db, "users", uid, "alerts"), where("ownerId", "==", uid), limit(30));
    const snap = await getDocs(q);
    return snap.docs
      .map(d => {
        const data = d.data();
        return {
          id: d.id,
          severity: normalizeRiskLevel(String(data.severity || "Moderate")),
          category: String(data.category || "Security"),
          title: String(data.title || "Security alert"),
          detail: String(data.detail || ""),
          acknowledged: Boolean(data.acknowledged),
          createdAt: toIso(data.createdAt),
          _ms: toMs(data.createdAt)
        };
      })
      .sort((a, b) => b._ms - a._ms)
      .map(({ _ms: _unused, ...rest }) => rest);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createUserAlert(
  uid: string,
  alert: { id?: string; severity: RiskLevel; category: string; title: string; detail: string }
): Promise<CloudAlert> {
  const safeId = safeDocId(alert.id);
  const path = `users/${uid}/alerts/${safeId}`;
  const payload = {
    ownerId: uid,
    severity: normalizeRiskLevel(alert.severity),
    category: clampStr(alert.category, 80, "Security"),
    title: clampStr(alert.title, 160, "Security alert"),
    detail: clampStr(alert.detail, 500, "Review account activity."),
    acknowledged: false,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "users", uid, "alerts", safeId), payload);
    return {
      id: safeId,
      severity: payload.severity,
      category: payload.category,
      title: payload.title,
      detail: payload.detail,
      acknowledged: false,
      createdAt: new Date().toISOString()
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function acknowledgeUserAlert(uid: string, alertId: string) {
  const path = `users/${uid}/alerts/${alertId}`;
  const ref = doc(db, "users", uid, "alerts", alertId);
  try {
    await updateDoc(ref, {
      acknowledged: true,
      updatedAt: serverTimestamp()
    });
  } catch (updateErr) {
    try {
      await deleteDoc(ref);
    } catch {
      handleFirestoreError(updateErr, OperationType.UPDATE, path);
    }
  }
}

export async function acknowledgeAllUserAlerts(uid: string, alertIds: string[]) {
  await Promise.allSettled(
    alertIds.map(alertId => acknowledgeUserAlert(uid, alertId))
  );
}

/* ---- Security Audit Logs ---- */
export async function listUserAuditLogs(uid: string): Promise<CloudAuditLog[]> {
  const path = `users/${uid}/auditLogs`;
  try {
    const q = query(collection(db, "users", uid, "auditLogs"), where("ownerId", "==", uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map(d => {
        const data = d.data();
        return {
          id: d.id,
          action: String(data.action || "Activity"),
          category: String(data.category || "Account"),
          detail: String(data.detail || ""),
          device: String(data.device || "Web"),
          status: (data.status === "warning" || data.status === "blocked" ? data.status : "success") as
            | "success"
            | "warning"
            | "blocked",
          createdAt: toIso(data.createdAt),
          _ms: toMs(data.createdAt)
        };
      })
      .sort((a, b) => b._ms - a._ms)
      .map(({ _ms: _unused, ...rest }) => rest);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createUserAuditLog(
  uid: string,
  entry: {
    id?: string;
    action: string;
    category: string;
    detail: string;
    device: string;
    status: "success" | "warning" | "blocked";
  }
): Promise<CloudAuditLog> {
  const safeId = safeDocId(entry.id);
  const path = `users/${uid}/auditLogs/${safeId}`;
  const payload = {
    ownerId: uid,
    action: clampStr(entry.action, 120, "Activity"),
    category: clampStr(entry.category, 80, "Account"),
    detail: clampStr(entry.detail, 400, "Event recorded"),
    device: clampStr(entry.device, 150, "Web"),
    status: entry.status,
    createdAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "users", uid, "auditLogs", safeId), payload);
    return {
      id: safeId,
      action: payload.action,
      category: payload.category,
      detail: payload.detail,
      device: payload.device,
      status: payload.status,
      createdAt: new Date().toISOString()
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

/* ---- Admin Organization Collections ---- */
export async function listOrgMembers(): Promise<CloudOrgMember[]> {
  const path = "orgMembers";
  try {
    const q = query(collection(db, "orgMembers"), where("status", "in", ["Active", "Suspended"]), limit(50));
    const snap = await getDocs(q);
    return snap.docs.map(d => {
      const data = d.data();
      return {
        id: d.id,
        name: String(data.name || ""),
        email: String(data.email || ""),
        role: (data.role === "Admin" || data.role === "Analyst" ? data.role : "Member") as
          | "Admin"
          | "Analyst"
          | "Member",
        department: String(data.department || "General"),
        mfaEnabled: Boolean(data.mfaEnabled),
        riskScore: typeof data.riskScore === "number" ? data.riskScore : 25,
        status: (data.status === "Suspended" ? "Suspended" : "Active") as "Active" | "Suspended",
        createdAt: toIso(data.createdAt)
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createOrgMember(member: Omit<CloudOrgMember, "id" | "createdAt">): Promise<CloudOrgMember> {
  const id = safeDocId();
  const path = `orgMembers/${id}`;
  const payload = {
    name: clampStr(member.name, 100, "Member"),
    email: clampStr(member.email, 200, "member@example.com"),
    role: member.role,
    department: clampStr(member.department, 80, "Engineering"),
    mfaEnabled: Boolean(member.mfaEnabled),
    riskScore: Math.max(0, Math.min(100, Math.round(Number(member.riskScore) || 20))),
    status: member.status,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "orgMembers", id), payload);
    return { id, ...payload, createdAt: new Date().toISOString() };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateOrgMember(
  id: string,
  fields: Pick<CloudOrgMember, "role" | "department" | "mfaEnabled" | "riskScore" | "status">,
  fallbackMember?: Pick<CloudOrgMember, "name" | "email">
) {
  const safeId = safeDocId(id);
  const path = `orgMembers/${safeId}`;
  const ref = doc(db, "orgMembers", safeId);
  const normalizedUpdate = {
    role: fields.role,
    department: clampStr(fields.department, 80, "General"),
    mfaEnabled: Boolean(fields.mfaEnabled),
    riskScore: Math.max(0, Math.min(100, Math.round(Number(fields.riskScore) || 0))),
    status: fields.status,
    updatedAt: serverTimestamp()
  };
  try {
    const existing = await getDoc(ref);
    if (existing.exists()) {
      await updateDoc(ref, normalizedUpdate);
    } else {
      await setDoc(ref, {
        name: clampStr(fallbackMember?.name || "Member", 100, "Member"),
        email: clampStr(fallbackMember?.email || "member@example.com", 200, "member@example.com"),
        ...normalizedUpdate,
        createdAt: serverTimestamp()
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteOrgMember(id: string) {
  const safeId = safeDocId(id);
  const path = `orgMembers/${safeId}`;
  try {
    await deleteDoc(doc(db, "orgMembers", safeId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function listOrgIncidents(): Promise<CloudOrgIncident[]> {
  const path = "orgIncidents";
  try {
    const q = query(
      collection(db, "orgIncidents"),
      where("status", "in", ["Open", "Investigating", "Resolved"]),
      limit(40)
    );
    const snap = await getDocs(q);
    return snap.docs
      .map(d => {
        const data = d.data();
        return {
          id: d.id,
          title: String(data.title || "Incident"),
          severity: normalizeRiskLevel(String(data.severity || "Moderate")),
          status: (data.status === "Investigating" || data.status === "Resolved" ? data.status : "Open") as
            | "Open"
            | "Investigating"
            | "Resolved",
          reportedBy: String(data.reportedBy || "Admin"),
          summary: String(data.summary || ""),
          createdAt: toIso(data.createdAt),
          _ms: toMs(data.createdAt)
        };
      })
      .sort((a, b) => b._ms - a._ms)
      .map(({ _ms: _unused, ...rest }) => rest);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createOrgIncident(
  incident: Omit<CloudOrgIncident, "id" | "createdAt">
): Promise<CloudOrgIncident> {
  const id = safeDocId();
  const path = `orgIncidents/${id}`;
  const payload = {
    title: clampStr(incident.title, 160, "Security incident"),
    severity: normalizeRiskLevel(incident.severity),
    status: incident.status,
    reportedBy: clampStr(incident.reportedBy, 150, "Admin"),
    summary: clampStr(incident.summary, 1000, "Under review."),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, "orgIncidents", id), payload);
    return { id, ...payload, createdAt: new Date().toISOString() };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateOrgIncident(
  id: string,
  fields: Pick<CloudOrgIncident, "severity" | "status" | "summary">,
  fallbackIncident?: Pick<CloudOrgIncident, "title" | "reportedBy">
) {
  const safeId = safeDocId(id);
  const path = `orgIncidents/${safeId}`;
  const ref = doc(db, "orgIncidents", safeId);
  const normalizedUpdate = {
    severity: normalizeRiskLevel(fields.severity),
    status: fields.status,
    summary: clampStr(fields.summary, 1000, "Updated."),
    updatedAt: serverTimestamp()
  };
  try {
    const existing = await getDoc(ref);
    if (existing.exists()) {
      await updateDoc(ref, normalizedUpdate);
    } else {
      await setDoc(ref, {
        title: clampStr(fallbackIncident?.title || "Security incident", 160, "Security incident"),
        reportedBy: clampStr(fallbackIncident?.reportedBy || "Admin", 150, "Admin"),
        ...normalizedUpdate,
        createdAt: serverTimestamp()
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}
