import "dotenv/config";
import express from "express";
import cors from "cors";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GoogleGenAI, ThinkingLevel, Type } from "@google/genai";
import { z } from "zod";
import {
  analyzePrivacyThreats,
  scanDigitalFootprint,
  analyzePhishingMessage,
  checkDataBreachExposure,
  detectAndMaskPii,
  analyzePrivacyCompliance,
  predictPrivacyRiskTrend,
  explainPrivacyPolicyStructured,
  buildIncidentResponsePlan,
  buildSmartRecommendations,
  EMERGING_THREATS_FEED,
  analyzeThreatIndicator,
  explainSuspiciousActivity,
  scanUrlSafety,
  PHISHING_SIMULATION_SCENARIOS
} from "./server/securityEngines.ts";
import {
  CYBERSECURITY_KNOWLEDGE_BASE,
  retrieveKnowledgeChunks,
  buildRagFallbackAnswer
} from "./server/ragKnowledgeBase.ts";

const PORT = Number(process.env.PORT || 3000);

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

const dataDir = path.resolve("data");
const storePath = path.join(dataDir, "demo-store.json");
const assessmentStorePath = path.join(os.tmpdir(), "privacyshield-latest-assessment.json");
fs.mkdirSync(dataDir, { recursive: true });

const seed: InventoryItem[] = [
  { id: "demo-1", category: "Contact information", service: "Sample learning portal", purpose: "Account communication", shared: true, protection: "MFA enabled", createdAt: "2026-11-12" },
  { id: "demo-2", category: "Location preference", service: "Sample map app", purpose: "Local recommendations", shared: true, protection: "Permission review needed", createdAt: "2026-11-18" },
  { id: "demo-3", category: "Profile details", service: "Sample community forum", purpose: "Public profile", shared: false, protection: "Visibility limited", createdAt: "2026-11-22" }
];

function readItems(): InventoryItem[] {
  try {
    return JSON.parse(fs.readFileSync(storePath, "utf8"));
  } catch {
    fs.writeFileSync(storePath, JSON.stringify(seed, null, 2));
    return seed;
  }
}

function writeItems(items: InventoryItem[]) {
  fs.writeFileSync(storePath, JSON.stringify(items, null, 2));
}

type AssessmentRecord = ReturnType<typeof scoreInventory>;

function readLatestAssessment(): AssessmentRecord | null {
  try {
    return JSON.parse(fs.readFileSync(assessmentStorePath, "utf8"));
  } catch {
    return null;
  }
}

function writeLatestAssessment(assessment: AssessmentRecord) {
  fs.writeFileSync(assessmentStorePath, JSON.stringify(assessment, null, 2));
}

const itemSchema = z.object({
  id: z.string().min(1),
  category: z.string().min(1).max(100),
  service: z.string().min(1).max(150),
  purpose: z.string().min(1).max(1200),
  shared: z.boolean(),
  protection: z.string().max(100),
  encrypted: z.boolean().optional(),
  createdAt: z.string().optional()
});

const itemUpdateSchema = itemSchema.omit({ id: true });

const assessmentSchema = z.object({
  inventory: z.array(itemSchema).max(500)
});

function scoreInventory(items: InventoryItem[]) {
  const count = Math.max(items.length, 1);
  const sharedRatio = items.filter(x => x.shared).length / count;
  const weakProtection = items.filter(x => /not reviewed|permission review needed/i.test(x.protection)).length / count;
  const vaguePurpose = items.filter(x => x.purpose.trim().length < 8).length / count;
  const exposure = Math.round(sharedRatio * 100);
  const controls = Math.round(weakProtection * 100);
  const purpose = Math.round(vaguePurpose * 100);
  const controlGap = Math.round(Math.min(100, weakProtection * 80 + sharedRatio * 20));
  const score = Math.round(0.30 * exposure + 0.25 * controls + 0.25 * purpose + 0.20 * controlGap);
  const level = score >= 75 ? "Critical" : score >= 50 ? "High" : score >= 25 ? "Moderate" : "Low";
  const recommendations: string[] = [];
  if (sharedRatio > 0.4) recommendations.push("Review which services genuinely need each shared data category; remove optional sharing where it is not needed.");
  if (weakProtection > 0) recommendations.push("Review account protection and app permissions; enable MFA where available.");
  if (vaguePurpose > 0) recommendations.push("Write a clear purpose for each inventory record and periodically check whether that purpose is still necessary.");
  if (!recommendations.length) recommendations.push("Continue reviewing permissions and account security periodically; keep only the data records needed for your purposes.");
  recommendations.push("Use unique passwords with a trusted password manager; never record passwords in this inventory.");
  const factors = [
    { name: "Sharing exposure", score: exposure, explanation: `${items.filter(x => x.shared).length} of ${items.length} records are marked as shared.` },
    { name: "Protection control gaps", score: controls, explanation: `${items.filter(x => /not reviewed|permission review needed/i.test(x.protection)).length} records need a protection review.` },
    { name: "Purpose clarity", score: purpose, explanation: `${items.filter(x => x.purpose.trim().length < 8).length} records have a short or unclear purpose.` },
    { name: "Combined control gap", score: controlGap, explanation: "A simple weighted indicator combining sharing and protection review status." }
  ];
  return { id: crypto.randomUUID(), score, level, createdAt: new Date().toISOString(), factors, recommendations };
}

async function startServer() {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);

  const allowedOrigins = (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map(o => o.trim())
    .filter(Boolean);
  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) return callback(null, true);
        if (allowedOrigins.length === 0) {
          if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin) || /\.run\.app$/i.test(origin)) {
            return callback(null, true);
          }
          return callback(null, true);
        }
        return callback(null, allowedOrigins.includes(origin));
      }
    })
  );

  // Protective HTTP security headers (iframe-safe for AI Studio preview)
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(), geolocation=(), payment=()");
    next();
  });

  app.use(express.json({ limit: "8mb" }));

  // Sliding-window in-memory API rate limiter
  const rateBuckets = new Map<string, number[]>();
  const AI_RATE_LIMIT_PATHS = new Set([
    "/api/assistant",
    "/api/assistant/tts",
    "/api/assistant/transcribe",
    "/api/assistant/translate",
    "/api/rag/query",
    "/api/phishing/simulate",
    "/api/tutor/quiz",
    "/api/policy/explain"
  ]);

  app.use("/api", (req, res, next) => {
    if (req.path === "/health" || req.path === "/system/capabilities") {
      return next();
    }
    const ip = (req.ip || req.socket.remoteAddress || "local").replace(/^::ffff:/, "");
    const isAiEndpoint = AI_RATE_LIMIT_PATHS.has(`/api${req.path}`);
    const windowMs = 60_000;
    const maxRequests = isAiEndpoint ? 35 : 140;
    const key = `${ip}:${isAiEndpoint ? "ai" : "std"}`;
    const now = Date.now();
    const recent = (rateBuckets.get(key) || []).filter(ts => now - ts < windowMs);

    res.setHeader("X-RateLimit-Limit", String(maxRequests));
    res.setHeader("X-RateLimit-Remaining", String(Math.max(0, maxRequests - recent.length - 1)));

    if (recent.length >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - recent[0])) / 1000));
      res.setHeader("Retry-After", String(retryAfterSec));
      return res.status(429).json({
        error: `Too many requests. Please wait ${retryAfterSec}s before trying again.`
      });
    }

    recent.push(now);
    rateBuckets.set(key, recent);
    if (rateBuckets.size > 500) {
      const oldestKey = rateBuckets.keys().next().value;
      if (oldestKey) rateBuckets.delete(oldestKey);
    }
    return next();
  });

  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok", app: "PrivacyShield Personal Cybersecurity Platform" });
  });

  app.get("/api/system/capabilities", (_req, res) => {
    res.json({
      geminiConfigured: resolveGeminiApiKeys().length > 0,
      hibpConfigured: Boolean((process.env.HIBP_API_KEY || "").trim()),
      rateLimitEnabled: true,
      ragArticlesCount: CYBERSECURITY_KNOWLEDGE_BASE.length,
      supportedLanguagesCount: SUPPORTED_LANGUAGES.length,
      localPasswordProcessing: true,
      externalScanConsentRequired: true
    });
  });

  app.get("/api/inventory", (_req, res) => {
    res.json({ items: readItems() });
  });

  app.post("/api/inventory", (req, res) => {
    const parsed = itemSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid inventory record", details: parsed.error.flatten() });
    }
    const items = readItems();
    const record: InventoryItem = {
      ...parsed.data,
      createdAt: parsed.data.createdAt || new Date().toISOString().slice(0, 10)
    };
    items.unshift(record);
    writeItems(items);
    return res.status(201).json({ item: record });
  });

  app.put("/api/inventory/:id", (req, res) => {
    const parsed = itemUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid inventory update", details: parsed.error.flatten() });
    }
    const items = readItems();
    const index = items.findIndex(x => x.id === req.params.id);
    if (index === -1) {
      return res.status(404).json({ error: "Inventory record not found" });
    }
    const updated: InventoryItem = {
      ...items[index],
      ...parsed.data,
      id: items[index].id,
      createdAt: items[index].createdAt
    };
    items[index] = updated;
    writeItems(items);
    return res.json({ item: updated });
  });

  app.delete("/api/inventory/:id", (req, res) => {
    const items = readItems();
    const next = items.filter(x => x.id !== req.params.id);
    if (next.length === items.length) {
      return res.status(404).json({ deleted: false, error: "Inventory record not found" });
    }
    writeItems(next);
    return res.json({ deleted: true });
  });

  app.get("/api/assessments/latest", (_req, res) => {
    return res.json({ assessment: readLatestAssessment() });
  });

  app.post("/api/assessments", (req, res) => {
    const parsed = assessmentSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid assessment input" });
    }
    const normalized: InventoryItem[] = parsed.data.inventory.map(item => ({
      ...item,
      createdAt: item.createdAt || new Date().toISOString().slice(0, 10)
    }));
    const assessment = scoreInventory(normalized);
    writeLatestAssessment(assessment);
    return res.json({ assessment });
  });

  const SUPPORTED_LANGUAGES = [
    "English",
    "Hindi",
    "Kannada",
    "Tamil",
    "Telugu",
    "Malayalam",
    "Marathi",
    "Bengali",
    "Gujarati",
    "Punjabi",
    "Odia",
    "Assamese",
    "Urdu",
    "Konkani",
    "Manipuri",
    "Nepali",
    "Sanskrit",
    "Sindhi",
    "Kashmiri",
    "Maithili",
    "Dogri",
    "Bodo",
    "Santali",
    "Spanish",
    "French"
  ] as const;

  const assistantSchema = z.object({
    question: z.string().trim().min(1, "Please enter a privacy question.").max(1200, "Question must be 1200 characters or fewer."),
    language: z.enum(SUPPORTED_LANGUAGES).optional(),
    copilotMode: z.enum(["general", "account_protection", "privacy_settings", "security_incident"]).optional(),
    history: z
      .array(
        z.object({
          role: z.enum(["user", "assistant"]),
          text: z.string().max(1500)
        })
      )
      .max(10)
      .optional(),
    context: z.object({
      inventoryCount: z.number().int().min(0).max(500).optional(),
      riskLevel: z.enum(["Low", "Moderate", "High", "Critical"]).optional(),
      riskScore: z.number().int().min(0).max(100).optional(),
      openAlerts: z.number().int().min(0).max(100).optional(),
      completedChecks: z.number().int().min(0).max(50).optional(),
      latestQuizSummary: z.string().max(200).optional()
    }).optional()
  });

  function resolveGeminiApiKeys(): string[] {
    const rawList = [
      process.env.AI_ASSISTANT_API_KEY,
      process.env.GEMINI_API_KEY,
      process.env.GOOGLE_API_KEY,
      process.env["AI Assistant_API_KEY"],
      process.env.API_KEY
    ]
      .map(v => (v || "").trim().replace(/^["']|["']$/g, ""))
      .filter(Boolean);

    // Preserve explicit priority: AI_ASSISTANT_API_KEY first, then GEMINI_API_KEY as automatic fallback
    return Array.from(new Set(rawList));
  }

  function resolveGeminiApiKey(): string | null {
    return resolveGeminiApiKeys()[0] ?? null;
  }

  function classifyGeminiError(error: unknown, apiKey: string): { status: number; message: string } {
    const err = error as { status?: number; code?: number; message?: string };
    const status = typeof err?.status === "number" ? err.status : typeof err?.code === "number" ? err.code : 0;
    const msg = String(err?.message || "");

    if (status === 429 || /RESOURCE_EXHAUSTED|quota|rate limit/i.test(msg)) {
      return {
        status: 429,
        message:
          "Gemini API rate limit or quota reached. Wait a few seconds and try again, or select a billing-enabled key in Settings > Secrets."
      };
    }
    if (
      status === 401 ||
      status === 403 ||
      /PERMISSION_DENIED|API_KEY_INVALID|API key not valid|invalid api key|unauthenticated|ACCESS_DENIED/i.test(msg)
    ) {
      return {
        status: 403,
        message: apiKey.startsWith("AQ.")
          ? "The configured API key was denied permission (HTTP 403). Open Settings > Secrets, verify AI_ASSISTANT_API_KEY or select 'Default Gemini API Key' for GEMINI_API_KEY."
          : "The Gemini API key was rejected (HTTP 403). Open Settings > Secrets, select 'Default Gemini API Key' for GEMINI_API_KEY, and save."
      };
    }
    if (status === 400 || /INVALID_ARGUMENT/i.test(msg)) {
      return {
        status: 400,
        message: "The AI service rejected this request format. Please try a shorter message or switch to Default Gemini API Key in Settings > Secrets."
      };
    }
    if (status === 404 || /NOT_FOUND/i.test(msg)) {
      return {
        status: 502,
        message: "The configured Gemini model is not available on this key. Open Settings > Secrets and select 'Default Gemini API Key' for GEMINI_API_KEY."
      };
    }
    return {
      status: 502,
      message: "The AI privacy assistant could not complete your request right now. Please check AI_ASSISTANT_API_KEY / GEMINI_API_KEY in Settings > Secrets and try again."
    };
  }

  const SYSTEM_INSTRUCTION =
    "You are PrivacyShield, a personal privacy education assistant. Provide concise, practical, actionable privacy recommendations in plain language (3 to 5 bullet points or short paragraphs). Never ask for passwords, government ID numbers, bank details, private keys, or real personal secrets. Do not claim to detect breaches or give legal advice. If the user includes sensitive data, advise them not to share it and do not repeat it.";

  function buildGeminiClient(apiKey: string, useVertex = false): GoogleGenAI {
    return new GoogleGenAI({
      apiKey,
      ...(useVertex ? { vertexai: true } : {}),
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build"
        }
      }
    });
  }

  async function callGeminiContent(
    options: {
      contents: Parameters<GoogleGenAI["models"]["generateContent"]>[0]["contents"];
      config?: Parameters<GoogleGenAI["models"]["generateContent"]>[0]["config"];
      maxRetries?: number;
    }
  ): Promise<{ response: Awaited<ReturnType<GoogleGenAI["models"]["generateContent"]>>; apiKey: string }> {
    const apiKeys = resolveGeminiApiKeys();
    if (apiKeys.length === 0) {
      throw new Error("Gemini API key is missing");
    }

    const maxRetries = Math.min(options.maxRetries ?? 1, 1);
    let lastError: unknown;

    for (const apiKey of apiKeys) {
      const isVertexExpressKey = apiKey.startsWith("AQ.");
      const modes = isVertexExpressKey ? [true, false] : [false];

      for (const useVertex of modes) {
        const ai = buildGeminiClient(apiKey, useVertex);
        const modelsToTry = ["gemini-4-hydrogen", "gemini-3.1-flash-lite"];

        for (const model of modelsToTry) {
          for (let attempt = 0; attempt <= maxRetries; attempt++) {
            try {
              const mergedConfig =
                model === "gemini-4-hydrogen"
                  ? {
                      ...(options.config ?? {}),
                      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW }
                    }
                  : options.config;
              const response = await ai.models.generateContent({
                model,
                contents: options.contents,
                ...(mergedConfig ? { config: mergedConfig } : {})
              });
              return { response, apiKey };
            } catch (error) {
              lastError = error;
              const err = error as { status?: number; code?: number; message?: string };
              const status = typeof err?.status === "number" ? err.status : typeof err?.code === "number" ? err.code : 0;
              const msg = String(err?.message || "");

              if (status === 404 || /NOT_FOUND/i.test(msg)) {
                break; // try next model
              }

              if (status === 400 || status === 401 || status === 403 || /PERMISSION_DENIED|API_KEY_INVALID|ACCESS_DENIED/i.test(msg)) {
                break; // try next model / mode / key
              }

              const isRateLimit =
                status === 429 ||
                status === 503 ||
                /RESOURCE_EXHAUSTED|UNAVAILABLE|quota|rate limit/i.test(msg);
              if (isRateLimit) {
                if (attempt < maxRetries) {
                  await new Promise(resolve => setTimeout(resolve, 600 * Math.pow(2, attempt)));
                  continue;
                }
                break; // fail over to next model (e.g. gemini-3.1-flash-lite) or next key
              }

              const isTransientNet = /timeout|ECONNRESET/i.test(msg);
              if (isTransientNet && attempt < maxRetries) {
                await new Promise(resolve => setTimeout(resolve, 400 * Math.pow(2, attempt)));
                continue;
              }
              break;
            }
          }
        }
      }
    }

    throw lastError;
  }

  const assistantReplyCache = new Map<string, { answer: string; expiresAt: number }>();

  app.post("/api/assistant", async (req, res) => {
    const parsed = assistantSchema.safeParse(req.body);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0]?.message || "Please enter a privacy question.";
      return res.status(400).json({ error: firstIssue });
    }

    const { question, context, language = "English", copilotMode = "general", history = [] } = parsed.data;
    const replyCacheKey = history.length === 0 ? `${language}:${copilotMode}:${question.toLowerCase()}` : null;
    if (replyCacheKey) {
      const cached = assistantReplyCache.get(replyCacheKey);
      if (cached && cached.expiresAt > Date.now()) {
        return res.json({ answer: cached.answer, language });
      }
    }

    const modeDirectives: Record<string, string> = {
      account_protection:
        "Copilot Focus: Account Protection — prioritize MFA/passkeys, password manager hygiene, session revocation, and login hardening steps.\n",
      privacy_settings:
        "Copilot Focus: Privacy Settings — prioritize mobile/browser permissions, location limits, ad-tracking controls, and third-party OAuth cleanup.\n",
      security_incident:
        "Copilot Focus: Security Incident Recovery — give calm, immediate numbered containment steps (lock account, revoke sessions, change password, report fraud) without asking for secrets.\n",
      general: ""
    };

    const contextLine = context
      ? `Workspace summary (synthetic/user privacy posture): ${context.inventoryCount ?? "unknown"} vault records, illustrative risk score: ${context.riskScore ?? "unknown"}/100 (${context.riskLevel ?? "unknown"}), active alerts: ${context.openAlerts ?? 0}, completed privacy checks: ${context.completedChecks ?? 0}${context.latestQuizSummary ? `, latest quiz: ${context.latestQuizSummary}` : ""}.\n`
      : "";
    const langInstruction =
      language !== "English"
        ? `Respond entirely in clear, everyday ${language} so someone with limited cybersecurity knowledge can understand easily.\n`
        : "Respond in clear, simple English suitable for everyday users.\n";
    const matchedSources = retrieveKnowledgeChunks(question, { topK: 2 }).filter(
      c => c.relevanceScore >= 52
    );
    const ragGroundingBlock =
      matchedSources.length > 0
        ? `Verified Knowledge Base References (cite as [1], [2] when relevant):\n${matchedSources
            .map((s, idx) => `[${idx + 1}] ${s.title} (${s.source}): ${s.snippet}`)
            .join("\n")}\n\n`
        : "";

    const historyBlock = history.length > 0
      ? `Recent conversation:\n${history.map(h => `${h.role === "user" ? "User" : "Assistant"}: ${h.text}`).join("\n")}\n\n`
      : "";
    const prompt = `${langInstruction}${modeDirectives[copilotMode] || ""}${contextLine}${ragGroundingBlock}${historyBlock}User question: ${question}`;

    const activeApiKey = resolveGeminiApiKey() || "";
    try {
      const { response } = await callGeminiContent({
        contents: prompt,
        config: { systemInstruction: SYSTEM_INSTRUCTION },
        maxRetries: 2
      });
      const answer = response.text?.trim();
      if (!answer) {
        return res.status(502).json({ error: "Gemini returned an empty response. Please try rephrasing your question." });
      }
      if (replyCacheKey) {
        if (assistantReplyCache.size >= 80) {
          const oldest = assistantReplyCache.keys().next().value;
          if (oldest) assistantReplyCache.delete(oldest);
        }
        assistantReplyCache.set(replyCacheKey, {
          answer,
          expiresAt: Date.now() + 15 * 60 * 1000
        });
      }
      return res.json({
        answer,
        language,
        sources: matchedSources.map(s => ({
          id: s.id,
          title: s.title,
          source: s.source,
          category: s.category,
          relevanceScore: s.relevanceScore
        }))
      });
    } catch (error) {
      if (error instanceof Error && error.message === "Gemini API key is missing") {
        return res.status(503).json({
          error:
            "No Gemini API key is attached to the server. Open Settings > Secrets, select 'Default Gemini API Key' on the built-in GEMINI_API_KEY row, and save."
        });
      }
      const classified = classifyGeminiError(error, activeApiKey);
      return res.status(classified.status).json({ error: classified.message });
    }
  });

  const ttsClientCache = new Map<string, GoogleGenAI>();

  function getTtsGeminiClient(apiKey: string, useVertex = false): GoogleGenAI {
    const cacheKey = `${apiKey}:${useVertex ? "v" : "d"}`;
    const cached = ttsClientCache.get(cacheKey);
    if (cached) return cached;
    const client = new GoogleGenAI({
      apiKey,
      ...(useVertex ? { vertexai: true } : { apiVersion: "v1beta" }),
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build"
        }
      }
    });
    ttsClientCache.set(cacheKey, client);
    return client;
  }

  function cleanTextForSpeech(raw: string): string {
    return raw
      .replace(/```[\s\S]*?```/g, " ")
      .replace(/`([^`]+)`/g, "$1")
      .replace(/\*\*([^*]+)\*\*/g, "$1")
      .replace(/\*([^*]+)\*/g, "$1")
      .replace(/^#{1,6}\s+/gm, "")
      .replace(/^[\s]*[-*•]\s+/gm, "")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 1200);
  }

  /* ---- Feature 15: Multilingual Voice Output (Gemini TTS) ---- */
  const ttsReqSchema = z.object({
    text: z.string().trim().min(1, "No text to speak.").max(4000),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  const ttsAudioCache = new Map<string, { audioBase64: string; mimeType: string; expiresAt: number }>();

  app.post("/api/assistant/tts", async (req, res) => {
    const parsed = ttsReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Provide text to convert to speech." });
    }
    const language = parsed.data.language || "English";
    const spokenText = cleanTextForSpeech(parsed.data.text);
    if (!spokenText) {
      return res.status(400).json({ error: "No readable text to speak." });
    }

    const cacheKey = `${language}:${spokenText}`;
    const cachedAudio = ttsAudioCache.get(cacheKey);
    if (cachedAudio && cachedAudio.expiresAt > Date.now()) {
      return res.json({ audioBase64: cachedAudio.audioBase64, mimeType: cachedAudio.mimeType, language });
    }

    const apiKeys = resolveGeminiApiKeys();
    if (apiKeys.length === 0) {
      return res.status(503).json({
        error: "No Gemini API key is configured for multilingual voice playback."
      });
    }

    let firstError: unknown;
    let firstErrorKey = apiKeys[0];

    for (const apiKey of apiKeys) {
      const isVertexExpressKey = apiKey.startsWith("AQ.");
      const modes = isVertexExpressKey ? [false, true] : [false];
      const ttsModels = ["gemini-3.8-flash-lite-tts", "gemini-3.8-flash-tts"];

      for (const useVertex of modes) {
        const ttsAi = getTtsGeminiClient(apiKey, useVertex);
        for (const model of ttsModels) {
          for (let attempt = 0; attempt <= 1; attempt++) {
            try {
              const response = await ttsAi.models.generateContent({
                model,
                contents: [
                  {
                    role: "user",
                    parts: [
                      {
                        text: spokenText,
                        speechMetadata: {
                          style: `Clear, warm, natural native ${language} privacy assistant`
                        }
                      }
                    ]
                  }
                ],
                config: {
                  responseModalities: ["AUDIO"],
                  speechConfig: {
                    voiceConfig: {
                      prebuiltVoiceConfig: { voiceName: "Kore" }
                    }
                  }
                }
              });
              const part = response.candidates?.[0]?.content?.parts?.[0];
              const audioBase64 = part?.inlineData?.data;
              const mimeType = part?.inlineData?.mimeType || "audio/wav";
              if (audioBase64) {
                if (ttsAudioCache.size >= 100) {
                  const oldestKey = ttsAudioCache.keys().next().value;
                  if (oldestKey) ttsAudioCache.delete(oldestKey);
                }
                ttsAudioCache.set(cacheKey, {
                  audioBase64,
                  mimeType,
                  expiresAt: Date.now() + 60 * 60 * 1000
                });
                return res.json({ audioBase64, mimeType, language });
              }
              break;
            } catch (error) {
              if (!firstError) {
                firstError = error;
                firstErrorKey = apiKey;
              }
              const err = error as { status?: number; code?: number; message?: string };
              const status = typeof err?.status === "number" ? err.status : typeof err?.code === "number" ? err.code : 0;
              const msg = String(err?.message || "");
              if ((status === 429 || status === 503 || /RESOURCE_EXHAUSTED|UNAVAILABLE/i.test(msg)) && attempt === 0) {
                await new Promise(resolve => setTimeout(resolve, 1500));
                continue;
              }
              break;
            }
          }
        }
      }
    }

    const classified = classifyGeminiError(firstError, firstErrorKey);
    return res.status(classified.status).json({ error: classified.message });
  });

  /* ---- Feature 15: Multilingual Voice Input (Gemini Transcribe) ---- */
  const transcribeReqSchema = z.object({
    audioBase64: z.string().trim().min(40, "Audio clip is too short.").max(7_000_000),
    mimeType: z.string().trim().min(3).max(80),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/assistant/transcribe", async (req, res) => {
    const parsed = transcribeReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Record a short voice message and try again." });
    }
    const language = parsed.data.language || "English";
    const mimeType = parsed.data.mimeType.split(";")[0].trim() || "audio/webm";
    const apiKeys = resolveGeminiApiKeys();
    if (apiKeys.length === 0) {
      return res.status(503).json({
        error: "No Gemini API key is configured for multilingual voice transcription."
      });
    }

    let lastError: unknown;
    const activeApiKey = apiKeys[0];

    for (const apiKey of apiKeys) {
      const isVertexExpressKey = apiKey.startsWith("AQ.");
      const modes = isVertexExpressKey ? [true, false] : [false];
      for (const useVertex of modes) {
        const ai = buildGeminiClient(apiKey, useVertex);
        const models = ["gemini-3.5-transcribe", "gemini-3.1-flash-lite", "gemini-4-hydrogen"];
        for (const model of models) {
          try {
            const response = await ai.models.generateContent({
              model,
              contents: {
                parts: [
                  {
                    inlineData: {
                      mimeType,
                      data: parsed.data.audioBase64
                    }
                  },
                  {
                    text: `Transcribe this spoken ${language} audio accurately in ${language}. Return only the exact spoken words without quotes or extra commentary.`
                  }
                ]
              }
            });
            const transcript = response.text?.trim();
            if (transcript) {
              return res.json({ transcript, language });
            }
          } catch (error) {
            lastError = error;
            const err = error as { status?: number; code?: number; message?: string };
            const status = typeof err?.status === "number" ? err.status : typeof err?.code === "number" ? err.code : 0;
            const msg = String(err?.message || "");
            if (status === 404 || status === 429 || status === 503 || /NOT_FOUND|RESOURCE_EXHAUSTED|UNAVAILABLE/i.test(msg)) {
              continue;
            }
            if (status === 400 || status === 401 || status === 403 || /PERMISSION_DENIED|API_KEY_INVALID|ACCESS_DENIED/i.test(msg)) {
              break;
            }
          }
        }
      }
    }

    const classified = classifyGeminiError(lastError, activeApiKey);
    return res.status(classified.status).json({ error: classified.message });
  });

  /* ---- Feature 12: Multilingual Translation for Recommendations ---- */
  const translateReqSchema = z.object({
    items: z.array(z.string().trim().min(1).max(400)).min(1).max(10),
    language: z.enum(SUPPORTED_LANGUAGES)
  });

  app.post("/api/assistant/translate", async (req, res) => {
    const parsed = translateReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Provide recommendations and a target language." });
    }
    const { items, language } = parsed.data;
    if (language === "English") {
      return res.json({ language, translated: items, translations: items });
    }
    const activeApiKey = resolveGeminiApiKey() || "";
    try {
      const { response } = await callGeminiContent({
        contents: `Translate each privacy recommendation below into simple, everyday ${language}. Keep the exact same array length and order.\n${JSON.stringify(items)}`,
        config: {
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.ARRAY,
            items: { type: Type.STRING }
          }
        },
        maxRetries: 1
      });
      const translated = JSON.parse((response.text || "[]").trim());
      if (!Array.isArray(translated) || translated.length === 0) {
        return res.status(502).json({ error: "Translation returned empty output." });
      }
      return res.json({ language, translated, translations: translated });
    } catch (error) {
      if (error instanceof Error && error.message === "Gemini API key is missing") {
        return res.status(503).json({ error: "Select 'Default Gemini API Key' in Settings > Secrets to translate recommendations." });
      }
      const classified = classifyGeminiError(error, activeApiKey);
      return res.status(classified.status).json({ error: classified.message });
    }
  });

  /* ---- New Security Suite API Endpoints ---- */

  const threatReqSchema = z.object({
    inventory: z.array(itemSchema.extend({ encrypted: z.boolean().optional() })).max(500),
    recentActivities: z
      .array(
        z.object({
          action: z.string().max(150),
          timestamp: z.string().max(64),
          device: z.string().max(150).optional(),
          status: z.string().max(60).optional()
        })
      )
      .max(100)
      .optional(),
    riskThreshold: z.number().min(10).max(100).optional()
  });

  app.post("/api/threats/analyze", (req, res) => {
    const parsed = threatReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid threat analysis payload" });
    }
    const report = analyzePrivacyThreats(parsed.data);
    return res.json({ report });
  });

  const footprintReqSchema = z.object({
    urls: z.array(z.string().trim().max(300)).max(5),
    publicBioText: z.string().max(4000).optional(),
    externalConsent: z.boolean().optional()
  });

  app.post("/api/footprint/scan", async (req, res) => {
    const parsed = footprintReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Provide up to 5 valid public profile URLs." });
    }
    const report = await scanDigitalFootprint(parsed.data);
    return res.json({ report });
  });

  const urlScanReqSchema = z.object({
    url: z.string().trim().min(4, "Enter a website URL to scan.").max(500),
    externalConsent: z.boolean().optional()
  });

  app.post("/api/url/scan", async (req, res) => {
    const parsed = urlScanReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Enter a valid URL." });
    }
    try {
      const report = await scanUrlSafety(parsed.data.url, {
        externalConsent: Boolean(parsed.data.externalConsent)
      });
      return res.json({ report });
    } catch (err) {
      return res.status(400).json({
        error: err instanceof Error ? err.message : "Could not scan this URL."
      });
    }
  });

  const phishingReqSchema = z.object({
    sender: z.string().max(200).optional(),
    subject: z.string().max(300).optional(),
    message: z.string().trim().min(5, "Paste a message or email body to analyze.").max(6000),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/phishing/analyze", async (req, res) => {
    const parsed = phishingReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid phishing analysis input" });
    }
    const analysis = analyzePhishingMessage(parsed.data);
    let aiExplanation: string | null = null;
    try {
      const targetLang = parsed.data.language || "English";
      const prompt = `Respond in clear, everyday ${targetLang}. Analyze this suspicious message for phishing or social engineering risks in 3 concise plain-language bullet points. Never repeat any personal credentials.\nSender: ${parsed.data.sender || "Not provided"}\nSubject: ${parsed.data.subject || "Not provided"}\nMessage: ${parsed.data.message.slice(0, 1500)}`;
      const { response } = await callGeminiContent({
        contents: prompt,
        config: { systemInstruction: SYSTEM_INSTRUCTION },
        maxRetries: 0
      });
      aiExplanation = response.text?.trim() || null;
    } catch {
      aiExplanation = null;
    }
    return res.json({ analysis, aiExplanation });
  });

  const breachReqSchema = z.object({
    email: z.string().trim().email("Enter a valid email address.").max(200),
    externalConsent: z.boolean().optional()
  });

  app.post("/api/breach/check", async (req, res) => {
    const parsed = breachReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Enter a valid email address." });
    }
    const report = await checkDataBreachExposure(parsed.data.email, {
      externalConsent: Boolean(parsed.data.externalConsent)
    });
    return res.json({ report });
  });

  const piiReqSchema = z.object({
    text: z.string().trim().min(1, "Paste or upload text to scan for PII.").max(25000)
  });

  app.post("/api/pii/analyze", (req, res) => {
    const parsed = piiReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid text input." });
    }
    const result = detectAndMaskPii(parsed.data.text);
    return res.json({ result });
  });

  const complianceReqSchema = z.object({
    policyText: z.string().trim().min(10, "Paste a privacy policy excerpt to analyze.").max(25000),
    retentionDays: z.number().int().min(1).max(3650).optional(),
    hasExplicitConsent: z.boolean().optional()
  });

  app.post("/api/compliance/analyze", (req, res) => {
    const parsed = complianceReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid policy text." });
    }
    const report = analyzePrivacyCompliance(parsed.data);
    return res.json({ report });
  });

  const analyticsReqSchema = z.object({
    history: z
      .array(
        z.object({
          score: z.number().min(0).max(100),
          createdAt: z.string().max(64)
        })
      )
      .max(100)
  });

  app.post("/api/analytics/predict", (req, res) => {
    const parsed = analyticsReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid scan history input" });
    }
    const prediction = predictPrivacyRiskTrend(parsed.data.history);
    return res.json({ prediction });
  });

  /* ---- Feature 6: AI Privacy Policy Explainer (PDF + Text) ---- */
  const policyExplainSchema = z.object({
    policyText: z.string().max(30000).optional(),
    pdfBase64: z.string().max(6_000_000).optional(),
    fileName: z.string().max(180).optional(),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/policy/explain", async (req, res) => {
    const parsed = policyExplainSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Upload a PDF (max 4 MB) or paste privacy policy text." });
    }
    const { policyText, pdfBase64, fileName, language = "English" } = parsed.data;
    const hasPdf = Boolean(pdfBase64 && pdfBase64.trim().length > 20);
    const hasText = Boolean(policyText && policyText.trim().length >= 15);
    if (!hasPdf && !hasText) {
      return res.status(400).json({ error: "Upload a privacy policy PDF or paste at least 15 characters of policy text." });
    }

    const structured = hasText ? explainPrivacyPolicyStructured(policyText!.trim()) : null;
    let aiExplanation: string | null = null;
    let aiError: string | null = null;

    const activeApiKey = resolveGeminiApiKey() || "";
    try {
      const instruction = `You are a plain-language privacy policy explainer. Respond in ${language}. Summarize this privacy policy clearly under 4 short sections: (1) Plain-Language Summary, (2) Data Collected, (3) Third-Party Sharing, and (4) Privacy Concerns & What To Do. Avoid legal jargon.`;
      const parts: Array<{ text: string } | { inlineData: { mimeType: string; data: string } }> = [];
      if (hasPdf) {
        parts.push({
          inlineData: {
            mimeType: "application/pdf",
            data: pdfBase64!.trim()
          }
        });
      }
      parts.push({
        text: hasText
          ? `${instruction}\n\nPolicy excerpt (${fileName || "pasted text"}):\n${policyText!.slice(0, 18000)}`
          : `${instruction}\n\nAnalyze the attached privacy policy PDF (${fileName || "policy.pdf"}).`
      });
      const { response } = await callGeminiContent({
        contents: { parts },
        maxRetries: 1
      });
      aiExplanation = response.text?.trim() || null;
    } catch (error) {
      if (error instanceof Error && error.message === "Gemini API key is missing") {
        aiError = "No Gemini API key is configured. Open Settings > Secrets and select 'Default Gemini API Key' to analyze uploaded PDFs with Gemini.";
      } else {
        aiError = classifyGeminiError(error, activeApiKey).message;
      }
    }

    if (hasPdf && !hasText && !aiExplanation) {
      return res.status(502).json({ error: aiError || "Could not analyze the uploaded PDF right now." });
    }

    return res.json({
      fileName: fileName || "Policy Excerpt",
      language,
      structured,
      aiExplanation,
      aiError
    });
  });

  /* ---- Feature 7: AI Incident Response Assistant ---- */
  const incidentReqSchema = z.object({
    scenario: z.enum([
      "email_compromise",
      "banking_fraud",
      "social_hacked",
      "phishing_clicked",
      "device_malware",
      "breach_notice"
    ]),
    details: z.string().max(2000).optional(),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/incident/respond", async (req, res) => {
    const parsed = incidentReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Select a valid security incident scenario." });
    }
    const plan = buildIncidentResponsePlan(parsed.data);
    let aiGuidance: string | null = null;
    try {
      const prompt = `Respond in ${parsed.data.language || "English"}. A user experienced this security incident: ${plan.title}. Additional context: ${parsed.data.details || "None"}. Give 4 calm, prioritized step-by-step recovery instructions. Never ask for passwords or OTPs.`;
      const { response } = await callGeminiContent({
        contents: prompt,
        config: { systemInstruction: SYSTEM_INSTRUCTION },
        maxRetries: 0
      });
      aiGuidance = response.text?.trim() || null;
    } catch {
      aiGuidance = null;
    }
    return res.json({ plan, aiGuidance });
  });

  /* ---- Feature 8 & D: Personalized Cybersecurity Recommendation Engine ---- */
  const smartRecSchema = z.object({
    inventory: z.array(itemSchema).max(500),
    completedSteps: z.array(z.string().max(300)).max(30).optional(),
    totalChecklistSteps: z.number().int().min(1).max(30).optional(),
    quizHistory: z
      .array(
        z.object({
          topic: z.string().max(150),
          score: z.number().int().min(0).max(50),
          total: z.number().int().min(1).max(50),
          createdAt: z.string().max(64).optional()
        })
      )
      .max(20)
      .optional(),
    simulationStats: z
      .object({
        completed: z.number().int().min(0).max(500),
        avgAccuracy: z.number().min(0).max(100)
      })
      .optional()
  });

  app.post("/api/recommendations/smart", (req, res) => {
    const parsed = smartRecSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid recommendation payload" });
    }
    const recommendations = buildSmartRecommendations(parsed.data.inventory, {
      completedSteps: parsed.data.completedSteps,
      totalChecklistSteps: parsed.data.totalChecklistSteps,
      quizHistory: parsed.data.quizHistory,
      simulationStats: parsed.data.simulationStats
    });
    return res.json({ recommendations });
  });

  /* ---- Feature E: AI Phishing Simulation Lab (Safe Fictional Drills) ---- */
  const phishSimReqSchema = z.object({
    channel: z.enum(["Email", "SMS", "WhatsApp"]).optional(),
    difficulty: z.enum(["Beginner", "Intermediate", "Advanced"]).optional(),
    language: z.enum(SUPPORTED_LANGUAGES).optional(),
    generateWithAi: z.boolean().optional()
  });

  app.post("/api/phishing/simulate", async (req, res) => {
    const parsed = phishSimReqSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid simulation request." });
    }
    const channel = parsed.data.channel || "Email";
    const difficulty = parsed.data.difficulty || "Beginner";
    const language = parsed.data.language || "English";
    const generateWithAi = Boolean(parsed.data.generateWithAi);

    if (!generateWithAi) {
      const match =
        PHISHING_SIMULATION_SCENARIOS.find(s => s.channel === channel) ||
        PHISHING_SIMULATION_SCENARIOS[0];
      return res.json({
        scenarios: PHISHING_SIMULATION_SCENARIOS,
        activeScenario: match,
        source: "curated"
      });
    }

    const activeApiKey = resolveGeminiApiKey() || "";
    try {
      const prompt = `Create ONE safe, clearly FICTIONAL ${difficulty}-level phishing awareness training example for ${channel} in clear ${language}.
STRICT SAFETY RULES:
- Use ONLY fictional brand names (e.g., SampleBank, QuickParcel, CloudDesk) and RFC 2606 .invalid domains (e.g., https://sample-verify.example.invalid/check).
- Never reference real banks, real people, or real phishing domains, and never ask users to submit real credentials.
- Provide exactly 4 candidate checklist items in redFlags: 3 must be true red flags actually present in the message (isRedFlag: true) and 1 must be a safe distractor (isRedFlag: false).
- Include explainable AI fields (detectedIndicators, whyDangerous, nextSteps) in ${language}.`;

      const { response } = await callGeminiContent({
        contents: prompt,
        config: {
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              title: { type: Type.STRING },
              sender: { type: Type.STRING },
              subject: { type: Type.STRING },
              message: { type: Type.STRING },
              riskScore: { type: Type.INTEGER },
              redFlags: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    id: { type: Type.STRING },
                    label: { type: Type.STRING },
                    isRedFlag: { type: Type.BOOLEAN },
                    explanation: { type: Type.STRING }
                  },
                  required: ["id", "label", "isRedFlag", "explanation"]
                }
              },
              xai: {
                type: Type.OBJECT,
                properties: {
                  detectedIndicators: { type: Type.ARRAY, items: { type: Type.STRING } },
                  whyDangerous: { type: Type.STRING },
                  nextSteps: { type: Type.ARRAY, items: { type: Type.STRING } }
                },
                required: ["detectedIndicators", "whyDangerous", "nextSteps"]
              }
            },
            required: ["title", "sender", "subject", "message", "riskScore", "redFlags", "xai"]
          }
        },
        maxRetries: 1
      });

      const generated = JSON.parse((response.text || "{}").trim());
      const score = Math.max(45, Math.min(96, Number(generated.riskScore) || 78));
      const riskBand =
        score >= 81 ? "Critical risk" : score >= 61 ? "High risk" : score >= 31 ? "Medium risk" : "Low risk";
      return res.json({
        activeScenario: {
          id: `ai-sim-${Date.now()}`,
          channel,
          difficulty,
          title: String(generated.title || `Fictional ${channel} Phishing Drill`),
          sender: String(generated.sender || "alerts@sample-service.invalid"),
          subject: String(generated.subject || "Fictional Security Notice"),
          message: String(generated.message || ""),
          riskScore: score,
          riskBand,
          disclaimer: "AI-generated fictional training drill — safe educational example only; never enter real credentials.",
          redFlags: Array.isArray(generated.redFlags) ? generated.redFlags.slice(0, 5) : [],
          xai: generated.xai
        },
        source: "gemini"
      });
    } catch (error) {
      const classified = classifyGeminiError(error, activeApiKey);
      return res.status(classified.status).json({ error: classified.message });
    }
  });

  /* ---- Feature 10: AI Threat Intelligence Explainer ---- */
  app.get("/api/threat-intel/feed", (_req, res) => {
    return res.json({ feed: EMERGING_THREATS_FEED });
  });

  const threatIntelReqSchema = z.object({
    indicator: z.string().trim().min(2, "Enter a CVE ID, domain, IP, hash, or threat name.").max(300),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/threat-intel/explain", async (req, res) => {
    const parsed = threatIntelReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid threat indicator." });
    }
    const analysis = analyzeThreatIndicator(parsed.data.indicator);
    let aiExplanation: string | null = null;
    try {
      const prompt = `Respond in ${parsed.data.language || "English"}. Explain this cybersecurity threat indicator in plain language for a regular user: "${parsed.data.indicator}" (detected type: ${analysis.indicatorType}). Cover what it means, severity, and 3 preventive steps.`;
      const { response } = await callGeminiContent({
        contents: prompt,
        config: { systemInstruction: SYSTEM_INSTRUCTION },
        maxRetries: 0
      });
      aiExplanation = response.text?.trim() || null;
    } catch {
      aiExplanation = null;
    }
    return res.json({ analysis, aiExplanation });
  });

  /* ---- Feature 10: RAG-Powered Cybersecurity Knowledge Base ---- */
  app.get("/api/rag/articles", (_req, res) => {
    res.setHeader("Cache-Control", "public, max-age=3600");
    return res.json({
      articles: CYBERSECURITY_KNOWLEDGE_BASE,
      categories: Array.from(new Set(CYBERSECURITY_KNOWLEDGE_BASE.map(a => a.category)))
    });
  });

  const ragQuerySchema = z.object({
    query: z.string().trim().min(2, "Enter a cybersecurity question or topic to search.").max(600),
    category: z.string().max(80).optional(),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/rag/query", async (req, res) => {
    const parsed = ragQuerySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: parsed.error.issues[0]?.message || "Enter a valid knowledge base query."
      });
    }
    const { query, category, language = "English" } = parsed.data;
    const chunks = retrieveKnowledgeChunks(query, { category, topK: 3 });

    const contextBlock = chunks
      .map(
        (chunk, idx) =>
          `[${idx + 1}] Title: ${chunk.title}\nSource: ${chunk.source}\nCategory: ${chunk.category}\nExcerpt: ${chunk.snippet}\nKey Takeaways:\n- ${chunk.keyTakeaways.join("\n- ")}`
      )
      .join("\n\n");

    let answer: string | null = null;
    let synthesizedBy: "gemini-rag" | "local-retrieval" = "local-retrieval";
    let aiNotice: string | null = null;

    if (resolveGeminiApiKeys().length > 0) {
      try {
        const ragPrompt = `Respond entirely in clear, accessible ${language}.
You are answering using Retrieval-Augmented Generation (RAG). Base your answer STRICTLY on the verified knowledge base excerpts below, and include inline citations like [1] or [2] referring to the numbered sources. Give a concise 3-5 sentence answer followed by 2-3 actionable bullet points. Never invent external facts or ask for personal credentials.

RETRIEVED SOURCES:
${contextBlock}

USER QUESTION:
${query}`;
        const { response } = await callGeminiContent({
          contents: ragPrompt,
          config: { systemInstruction: SYSTEM_INSTRUCTION },
          maxRetries: 1
        });
        const text = response.text?.trim();
        if (text) {
          answer = text;
          synthesizedBy = "gemini-rag";
        }
      } catch (err) {
        const classified = classifyGeminiError(err, resolveGeminiApiKey() || "");
        aiNotice = classified.message;
      }
    } else {
      aiNotice = "Gemini API key not configured — showing direct retrieved knowledge base excerpts.";
    }

    if (!answer) {
      answer = buildRagFallbackAnswer(query, chunks);
    }

    return res.json({
      query,
      language,
      synthesizedBy,
      aiNotice,
      answer,
      sources: chunks
    });
  });

  /* ---- Feature 13: AI Cybersecurity Learning Tutor Quiz Generator ---- */
  const quizReqSchema = z.object({
    topic: z.string().trim().min(2).max(120),
    difficulty: z.enum(["Beginner", "Intermediate", "Advanced"]).optional(),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/tutor/quiz", async (req, res) => {
    const parsed = quizReqSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Select a valid cybersecurity topic." });
    }
    const difficulty = parsed.data.difficulty || "Beginner";
    const activeApiKey = resolveGeminiApiKey() || "";
    try {
      const { response } = await callGeminiContent({
        contents: `Create 3 practical ${difficulty}-level multiple-choice cybersecurity quiz questions in ${parsed.data.language || "English"} about "${parsed.data.topic}". Tailor question depth to ${difficulty} level (Beginner = everyday awareness, Intermediate = practical threat spotting & MFA/privacy settings, Advanced = attack chains, DNS/OAuth/header hygiene & incident containment). Each question must have 4 options, correctIndex (0-3), and a clear 1-sentence explanation.`,
        config: {
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                question: { type: Type.STRING },
                options: { type: Type.ARRAY, items: { type: Type.STRING } },
                correctIndex: { type: Type.INTEGER },
                explanation: { type: Type.STRING }
              }
            }
          }
        },
        maxRetries: 1
      });
      const questions = JSON.parse((response.text || "[]").trim());
      return res.json({ topic: parsed.data.topic, difficulty, questions });
    } catch (error) {
      if (error instanceof Error && error.message === "Gemini API key is missing") {
        return res.status(503).json({ error: "Configure 'Default Gemini API Key' in Settings > Secrets to generate custom AI quizzes." });
      }
      const classified = classifyGeminiError(error, activeApiKey);
      return res.status(classified.status).json({ error: classified.message });
    }
  });

  /* ---- Feature 14: AI Suspicious Activity Explainer ---- */
  const activityExplainSchema = z.object({
    auditLogs: z
      .array(
        z.object({
          action: z.string().max(150),
          category: z.string().max(100),
          detail: z.string().max(500),
          device: z.string().max(160),
          status: z.string().max(40),
          createdAt: z.string().max(64)
        })
      )
      .max(60),
    sessions: z
      .array(
        z.object({
          id: z.string().max(128),
          device: z.string().max(160),
          browser: z.string().max(160),
          status: z.string().max(40),
          mfaVerified: z.boolean(),
          createdAt: z.string().max(64)
        })
      )
      .max(30),
    language: z.enum(SUPPORTED_LANGUAGES).optional()
  });

  app.post("/api/activity/explain", async (req, res) => {
    const parsed = activityExplainSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid audit log or session payload." });
    }
    const report = explainSuspiciousActivity(parsed.data);
    let aiSummary: string | null = null;
    try {
      const targetLang = parsed.data.language || "English";
      const prompt = `Respond in clear, everyday ${targetLang}. Summarize these account security audit findings in 3 plain-language sentences and recommend top account protection steps:\nVerdict: ${report.verdict} (Risk ${report.riskScore}/100)\nFindings: ${report.findings.map(f => `${f.eventTitle}: ${f.whySuspicious}`).join(" | ")}`;
      const { response } = await callGeminiContent({
        contents: prompt,
        config: { systemInstruction: SYSTEM_INSTRUCTION },
        maxRetries: 0
      });
      aiSummary = response.text?.trim() || null;
    } catch {
      aiSummary = null;
    }
    return res.json({ report, aiSummary });
  });

  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API route not found" });
  });

  app.get("/sitemap.xml", (req, res) => {
    const rawOrigin = (process.env.APP_URL || `${req.protocol}://${req.get("host") || "localhost:3000"}`).replace(/\/+$/, "");
    const safeOrigin = rawOrigin.replace(/[<>&"']/g, "");
    const today = new Date().toISOString().slice(0, 10);
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>${safeOrigin}/</loc>
    <lastmod>${today}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>`;
    res.type("application/xml; charset=utf-8").send(xml);
  });

  if (process.env.NODE_ENV !== "production") {
    const [{ createServer: createViteServer }, { ALLOWED_HOSTS }] = await Promise.all([
      import("vite"),
      import("./vite.config.ts")
    ]);
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false, allowedHosts: ALLOWED_HOSTS },
      appType: "spa"
    });
    // HMR & WebSockets are disabled in this environment; serve a clean no-WS client shim
    // while keeping Vite's CSS injection (updateStyle/removeStyle) working properly.
    app.get("/@vite/client", (_req, res) => {
      res.type("application/javascript; charset=utf-8").send(`
const sheetsMap = new Map();
export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement("style");
    style.setAttribute("type", "text/css");
    style.setAttribute("data-vite-dev-id", id);
    style.textContent = content;
    document.head.appendChild(style);
  } else {
    style.textContent = content;
  }
  sheetsMap.set(id, style);
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    style.remove();
    sheetsMap.delete(id);
  }
}
export function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    invalidate() {},
    on() {},
    off() {},
    send() {}
  };
}
export function injectQuery(url) { return url; }
export class ErrorOverlay {}
`);
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve("dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`PrivacyShield running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
