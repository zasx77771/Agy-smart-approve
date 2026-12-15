/**
 * Persistent configuration, learned-approval state, and audit log storage.
 * Uses atomic temp-file + rename writes with Windows retry resilience.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PLUGIN_ROOT_FALLBACK = path.resolve(__dirname, '..');

export const DEFAULT_CONFIG = Object.freeze({
  enabled: true,
  mode: 'auto', // 'auto' (Win10 Auto-like) | 'strict' | 'balanced' | 'relaxed'
  scope: 'workspace', // 'workspace' (project-level TTL) | 'session' | 'global'
  workspaceTtlMinutes: 120,
  learnFromApprovals: true,
  explainOnPrompt: true,
  forceAskAction: 'force_ask', // 'force_ask' | 'ask'
  filePolicy: 'subtree', // 'subtree' | 'auto_read' | 'parent' | 'readonly_only'
  mcpPolicy: 'tiered', // 'tiered' | 'conservative' | 'server'
  tools: {
    run_command: true,
    files: true,
    mcp: true,
  },
  persistentAllow: [],
  forceAsk: [],
  neverAutoApprove: [],
  semanticReview: {
    enabled: false,
    provider: 'ollama', // 'ollama' | 'openai'
    baseUrl: 'http://127.0.0.1:11434',
    model: 'qwen2.5-coder:3b',
    apiKey: '',
    timeoutMs: 3000,
    keepAlive: '30m',
    allowWriteAutoApprove: false,
  },
  snapshot: {
    enabled: false,
    maxSnapshots: 30,
    onlyOnAutoApprove: false,
  },
});

const PENDING_TTL_MS = 10 * 60 * 1000; // 10 minutes
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_SESSIONS = 30;
const MAX_AUDIT_LINES = 500;
const TRIM_AUDIT_LINES = 300;

export function resolveDataDir(overrideDir) {
  if (overrideDir) return path.resolve(overrideDir);
  if (process.env.AGY_SMART_APPROVE_DATA_DIR) {
    return path.resolve(process.env.AGY_SMART_APPROVE_DATA_DIR);
  }
  return path.join(PLUGIN_ROOT_FALLBACK, '.data');
}

function ensureDir(dir) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

function readJsonSafe(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const raw = fs.readFileSync(filePath, 'utf8');
    if (!raw.trim()) return fallback;
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function sleepSync(ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    // tiny bounded spin for Windows rename contention
  }
}

function writeJsonAtomic(filePath, data) {
  ensureDir(path.dirname(filePath));
  const payload = JSON.stringify(data, null, 2) + '\n';
  const tmpPath = `${filePath}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;

  try {
    fs.writeFileSync(tmpPath, payload, 'utf8');
    let lastErr = null;
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        fs.renameSync(tmpPath, filePath);
        return;
      } catch (err) {
        lastErr = err;
        if (err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES')) {
          sleepSync(15 * (attempt + 1));
          continue;
        }
        break;
      }
    }
    // Fallback direct overwrite if rename repeatedly blocked on Windows
    fs.writeFileSync(filePath, payload, 'utf8');
    try { fs.unlinkSync(tmpPath); } catch {}
    if (lastErr && !fs.existsSync(filePath)) throw lastErr;
  } catch {
    try { fs.unlinkSync(tmpPath); } catch {}
  }
}

function mergeConfig(raw) {
  const obj = raw && typeof raw === 'object' ? raw : {};
  const tools = obj.tools && typeof obj.tools === 'object' ? obj.tools : {};
  const sem = obj.semanticReview && typeof obj.semanticReview === 'object' ? obj.semanticReview : {};
  const snap = obj.snapshot && typeof obj.snapshot === 'object' ? obj.snapshot : {};
  const semProvider = sem.provider === 'openai' ? 'openai' : 'ollama';
  const defaultBaseUrl = semProvider === 'openai'
    ? 'https://api.openai.com/v1'
    : DEFAULT_CONFIG.semanticReview.baseUrl;
  const defaultModel = semProvider === 'openai'
    ? 'gpt-4o-mini'
    : DEFAULT_CONFIG.semanticReview.model;
  return {
    enabled: typeof obj.enabled === 'boolean' ? obj.enabled : DEFAULT_CONFIG.enabled,
    mode: ['auto', 'strict', 'balanced', 'relaxed'].includes(obj.mode) ? obj.mode : DEFAULT_CONFIG.mode,
    scope: ['session', 'workspace', 'global'].includes(obj.scope) ? obj.scope : DEFAULT_CONFIG.scope,
    workspaceTtlMinutes:
      Number.isFinite(obj.workspaceTtlMinutes) && obj.workspaceTtlMinutes > 0
        ? Math.floor(obj.workspaceTtlMinutes)
        : DEFAULT_CONFIG.workspaceTtlMinutes,
    learnFromApprovals:
      typeof obj.learnFromApprovals === 'boolean'
        ? obj.learnFromApprovals
        : DEFAULT_CONFIG.learnFromApprovals,
    explainOnPrompt:
      typeof obj.explainOnPrompt === 'boolean'
        ? obj.explainOnPrompt
        : DEFAULT_CONFIG.explainOnPrompt,
    forceAskAction: obj.forceAskAction === 'ask' ? 'ask' : 'force_ask',
    filePolicy: ['subtree', 'auto_read', 'parent', 'readonly_only'].includes(obj.filePolicy)
      ? obj.filePolicy
      : DEFAULT_CONFIG.filePolicy,
    mcpPolicy: ['tiered', 'conservative', 'server'].includes(obj.mcpPolicy)
      ? obj.mcpPolicy
      : DEFAULT_CONFIG.mcpPolicy,
    tools: {
      run_command: typeof tools.run_command === 'boolean' ? tools.run_command : DEFAULT_CONFIG.tools.run_command,
      files: typeof tools.files === 'boolean' ? tools.files : DEFAULT_CONFIG.tools.files,
      mcp: typeof tools.mcp === 'boolean' ? tools.mcp : DEFAULT_CONFIG.tools.mcp,
    },
    persistentAllow: Array.isArray(obj.persistentAllow) ? obj.persistentAllow.filter(Boolean).map(String) : [],
    forceAsk: Array.isArray(obj.forceAsk) ? obj.forceAsk.filter(Boolean).map(String) : [],
    neverAutoApprove: Array.isArray(obj.neverAutoApprove) ? obj.neverAutoApprove.filter(Boolean).map(String) : [],
    semanticReview: {
      enabled: typeof sem.enabled === 'boolean' ? sem.enabled : DEFAULT_CONFIG.semanticReview.enabled,
      provider: semProvider,
      baseUrl: typeof sem.baseUrl === 'string' && sem.baseUrl.trim() ? sem.baseUrl.trim() : defaultBaseUrl,
      model: typeof sem.model === 'string' && sem.model.trim() ? sem.model.trim() : defaultModel,
      apiKey: typeof sem.apiKey === 'string' ? sem.apiKey.trim() : '',
      timeoutMs:
        Number.isFinite(Number(sem.timeoutMs)) && Number(sem.timeoutMs) >= 500
          ? Math.min(6000, Math.floor(Number(sem.timeoutMs)))
          : DEFAULT_CONFIG.semanticReview.timeoutMs,
      keepAlive: typeof sem.keepAlive === 'string' && sem.keepAlive.trim()
        ? sem.keepAlive.trim()
        : DEFAULT_CONFIG.semanticReview.keepAlive,
      allowWriteAutoApprove:
        typeof sem.allowWriteAutoApprove === 'boolean'
          ? sem.allowWriteAutoApprove
          : DEFAULT_CONFIG.semanticReview.allowWriteAutoApprove,
    },
    snapshot: {
      enabled: typeof snap.enabled === 'boolean' ? snap.enabled : DEFAULT_CONFIG.snapshot.enabled,
      maxSnapshots:
        Number.isFinite(Number(snap.maxSnapshots)) && Number(snap.maxSnapshots) >= 5
          ? Math.min(200, Math.floor(Number(snap.maxSnapshots)))
          : DEFAULT_CONFIG.snapshot.maxSnapshots,
      onlyOnAutoApprove:
        typeof snap.onlyOnAutoApprove === 'boolean'
          ? snap.onlyOnAutoApprove
          : DEFAULT_CONFIG.snapshot.onlyOnAutoApprove,
    },
  };
}

function createEmptyState() {
  return {
    version: 1,
    pending: {},
    sessions: {},
    workspaces: {},
    global: {},
  };
}

function pruneState(state, now = Date.now()) {
  const s = state && typeof state === 'object' ? state : createEmptyState();
  s.version = 1;
  s.pending = s.pending && typeof s.pending === 'object' ? s.pending : {};
  s.sessions = s.sessions && typeof s.sessions === 'object' ? s.sessions : {};
  s.workspaces = s.workspaces && typeof s.workspaces === 'object' ? s.workspaces : {};
  s.global = s.global && typeof s.global === 'object' ? s.global : {};

  // Prune stale pending tool calls
  for (const [id, entry] of Object.entries(s.pending)) {
    if (!entry || now - (entry.ts || 0) > PENDING_TTL_MS) {
      delete s.pending[id];
    }
  }

  // Prune expired or overflow sessions
  const sessionEntries = Object.entries(s.sessions).filter(
    ([, v]) => v && now - (v.updatedAt || 0) <= SESSION_TTL_MS
  );
  sessionEntries.sort((a, b) => (b[1].updatedAt || 0) - (a[1].updatedAt || 0));
  const keptSessions = {};
  for (const [id, v] of sessionEntries.slice(0, MAX_SESSIONS)) {
    keptSessions[id] = v;
  }
  s.sessions = keptSessions;

  // Prune expired workspace entries (approved signatures + cross-repo file trackers)
  for (const [wsKey, ws] of Object.entries(s.workspaces)) {
    if (!ws || typeof ws !== 'object') {
      delete s.workspaces[wsKey];
      continue;
    }
    ws.approved = ws.approved && typeof ws.approved === 'object' ? ws.approved : {};
    for (const [sig, rec] of Object.entries(ws.approved)) {
      if (!rec || (rec.expiresAt && rec.expiresAt <= now)) {
        delete ws.approved[sig];
      }
    }
    if (ws.crossFileSeen && typeof ws.crossFileSeen === 'object') {
      for (const [csig, rec] of Object.entries(ws.crossFileSeen)) {
        if (!rec || (rec.expiresAt && rec.expiresAt <= now)) {
          delete ws.crossFileSeen[csig];
        }
      }
      if (Object.keys(ws.crossFileSeen).length === 0) {
        delete ws.crossFileSeen;
      }
    }
    const hasSeen = ws.crossFileSeen && Object.keys(ws.crossFileSeen).length > 0;
    if (Object.keys(ws.approved).length === 0 && !hasSeen) {
      delete s.workspaces[wsKey];
    }
  }

  return s;
}

export function createStore(overrideDir) {
  const dataDir = resolveDataDir(overrideDir);
  const configPath = path.join(dataDir, 'config.json');
  const statePath = path.join(dataDir, 'state.json');
  const auditPath = path.join(dataDir, 'audit.jsonl');

  return {
    dataDir,
    configPath,
    statePath,
    auditPath,

    readConfig() {
      const raw = readJsonSafe(configPath, null);
      if (!raw) {
        const defaults = mergeConfig(DEFAULT_CONFIG);
        writeJsonAtomic(configPath, defaults);
        return defaults;
      }
      return mergeConfig(raw);
    },

    writeConfig(next) {
      const merged = mergeConfig(next);
      writeJsonAtomic(configPath, merged);
      return merged;
    },

    updateConfig(mutator) {
      const current = this.readConfig();
      const updated = mutator(structuredClone(current)) || current;
      return this.writeConfig(updated);
    },

    readState(now = Date.now()) {
      const raw = readJsonSafe(statePath, createEmptyState());
      return pruneState(raw, now);
    },

    writeState(state, now = Date.now()) {
      const pruned = pruneState(state, now);
      writeJsonAtomic(statePath, pruned);
      return pruned;
    },

    updateState(mutator, now = Date.now()) {
      const current = this.readState(now);
      const updated = mutator(current) || current;
      return this.writeState(updated, now);
    },

    appendAudit(entry) {
      try {
        ensureDir(dataDir);
        const line = JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n';
        fs.appendFileSync(auditPath, line, 'utf8');

        const stat = fs.statSync(auditPath);
        if (stat.size > 120_000) {
          const lines = fs.readFileSync(auditPath, 'utf8').trim().split('\n');
          if (lines.length > MAX_AUDIT_LINES) {
            const trimmed = lines.slice(-TRIM_AUDIT_LINES).join('\n') + '\n';
            fs.writeFileSync(auditPath, trimmed, 'utf8');
          }
        }
      } catch {
        // Audit logging must never break tool execution
      }
    },

    readAudit(limit = 20) {
      try {
        if (!fs.existsSync(auditPath)) return [];
        const lines = fs.readFileSync(auditPath, 'utf8').trim().split('\n').filter(Boolean);
        const slice = lines.slice(-Math.max(1, limit));
        return slice.map(l => {
          try { return JSON.parse(l); } catch { return { raw: l }; }
        });
      } catch {
        return [];
      }
    },
  };
}
