/**
 * Core PreToolUse / PostToolUse decision engine for agy-smart-approve.
 * Pure, deterministic, and side-effect isolated via injected store & clock.
 */

import { analyzeToolCall, matchUserPattern, normalizePathKey } from './matcher.mjs';
import {
  buildDecisionReasonZh,
  describeBlockedReasonZh,
  describeSignaturesZh,
} from './explainer.mjs';

const REJECTION_ERROR_RE = /\b(?:denied|rejected|cancel(?:ed|led)|not\s+approved|permission\s+denied|user\s+declined|aborted\s+by\s+user|approval\s+required)\b/i;

function resolveWorkspaceKey(payload) {
  const wsPaths = Array.isArray(payload?.workspacePaths) ? payload.workspacePaths : [];
  const base = wsPaths[0] || payload?.cwd || '';
  return base ? normalizePathKey(base) : '';
}

function isToolCategoryEnabled(toolCategory, config) {
  if (toolCategory === 'run_command') return Boolean(config.tools?.run_command);
  if (toolCategory === 'files') return Boolean(config.tools?.files);
  if (toolCategory === 'mcp') return Boolean(config.tools?.mcp);
  return false;
}

function matchesAnyRule(signatures, preview, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return null;
  for (const pat of patterns) {
    for (const sig of signatures) {
      if (matchUserPattern(sig, pat)) return pat;
    }
    if (preview && matchUserPattern(preview, pat)) return pat;
  }
  return null;
}

function findApprovalSource(signature, { config, state, conversationId, workspaceKey, now }) {
  // 1. Persistent user allow rules
  for (const pat of config.persistentAllow || []) {
    if (matchUserPattern(signature, pat)) {
      return { source: 'persistent', rule: pat };
    }
  }

  // 2. Active scope lookup
  if (config.scope === 'global') {
    if (state.global?.[signature]) {
      return { source: 'global', record: state.global[signature] };
    }
  }

  if (workspaceKey && (config.scope === 'workspace' || config.scope === 'global')) {
    const wsRec = state.workspaces?.[workspaceKey]?.approved?.[signature];
    if (wsRec && (!wsRec.expiresAt || wsRec.expiresAt > now)) {
      return { source: 'workspace', record: wsRec };
    }
  }

  // Always check current session as well (session approvals stay active in session/workspace/global)
  if (conversationId) {
    const sessRec = state.sessions?.[conversationId]?.approved?.[signature];
    if (sessRec) {
      return { source: 'session', record: sessRec };
    }
  }

  return null;
}

/**
 * Evaluate a PreToolUse payload and return the official hook JSON response.
 */
export function handlePreToolUse(payload, store, now = Date.now()) {
  const config = store.readConfig();
  if (!config.enabled) {
    return { decision: 'allow' };
  }

  const toolCall = payload?.toolCall || {};
  const toolName = String(toolCall.name || '');
  const toolCallId = String(toolCall.id || '');
  const conversationId = String(payload?.conversationId || '');
  const workspaceKey = resolveWorkspaceKey(payload);

  // Fast-path category skip before parsing
  if (toolName === 'run_command' && !config.tools?.run_command) {
    return { decision: 'allow' };
  }
  if ((toolName === 'read_file' || toolName === 'write_file' || toolName === 'edit_file') && !config.tools?.files) {
    return { decision: 'allow' };
  }
  if ((toolName === 'call_mcp_tool' || toolName.startsWith('mcp_')) && !config.tools?.mcp) {
    return { decision: 'allow' };
  }

  const analysis = analyzeToolCall(toolCall, config, {
    cwd: payload?.cwd || '',
    workspacePaths: Array.isArray(payload?.workspacePaths) ? payload.workspacePaths : [],
  });
  if (!isToolCategoryEnabled(analysis.toolCategory, config)) {
    return { decision: 'allow' };
  }

  // 1. Safety guard blocked -> never auto-approve, never learn
  if (!analysis.safe || analysis.signatures.length === 0) {
    const reasonZh = buildDecisionReasonZh('blocked_guard', {
      blockedReason: analysis.blockedReason,
    });
    const auditExplanation = buildDecisionReasonZh(
      'blocked_guard',
      { blockedReason: analysis.blockedReason },
      { withBadge: false }
    );
    if (analysis.toolCategory === 'run_command') {
      store.appendAudit({
        event: 'blocked_guard',
        tool: toolName,
        reason: analysis.blockedReason,
        explanation: auditExplanation,
        conversationId,
        workspaceKey: workspaceKey || null,
        preview: analysis.preview,
      });
    }
    return config.explainOnPrompt && analysis.toolCategory === 'run_command'
      ? { decision: 'ask', reason: reasonZh }
      : { decision: 'allow' };
  }

  // 2. Explicit forceAsk rule -> always prompt, never learn (overrides Win10 auto mode too!)
  const forceRule = matchesAnyRule(analysis.signatures, analysis.preview, config.forceAsk);
  if (forceRule) {
    const reasonZh = buildDecisionReasonZh('force_ask', {
      rule: forceRule,
      signatures: analysis.signatures,
    });
    const auditExplanation = buildDecisionReasonZh(
      'force_ask',
      { rule: forceRule, signatures: analysis.signatures },
      { withBadge: false }
    );
    store.appendAudit({
      event: 'force_ask',
      tool: toolName,
      rule: forceRule,
      signatures: analysis.signatures,
      explanation: auditExplanation,
      conversationId,
      workspaceKey: workspaceKey || null,
      preview: analysis.preview,
    });
    return {
      decision: config.forceAskAction === 'ask' ? 'ask' : 'force_ask',
      reason: reasonZh,
    };
  }

  // 2.5 Win10 Auto mode: immediately auto-approve statically verified read-only / test operations
  if (analysis.autoApproveImmediate) {
    const reasonZh = buildDecisionReasonZh('auto_readonly', {
      signatures: analysis.signatures,
    });
    const auditExplanation = buildDecisionReasonZh(
      'auto_readonly',
      { signatures: analysis.signatures },
      { withBadge: false }
    );
    store.appendAudit({
      event: 'auto_approve',
      tool: toolName,
      signatures: analysis.signatures,
      sources: ['win10_auto_readonly'],
      explanation: auditExplanation,
      conversationId,
      workspaceKey: workspaceKey || null,
      preview: analysis.preview,
    });
    return {
      decision: 'auto_approve',
      reason: reasonZh,
    };
  }

  // 3. Check whether EVERY required signature is already approved
  const state = store.readState(now);
  const matchedSources = [];
  let allApproved = true;

  for (const sig of analysis.signatures) {
    const hit = findApprovalSource(sig, { config, state, conversationId, workspaceKey, now });
    if (!hit) {
      allApproved = false;
      break;
    }
    matchedSources.push({ sig, ...hit });
  }

  if (allApproved) {
    // Update hit counters in state
    store.updateState((cur) => {
      for (const m of matchedSources) {
        if (m.source === 'session' && cur.sessions?.[conversationId]?.approved?.[m.sig]) {
          cur.sessions[conversationId].approved[m.sig].hits =
            (cur.sessions[conversationId].approved[m.sig].hits || 0) + 1;
          cur.sessions[conversationId].approved[m.sig].lastApprovedAt = now;
          cur.sessions[conversationId].updatedAt = now;
        } else if (m.source === 'workspace' && workspaceKey && cur.workspaces?.[workspaceKey]?.approved?.[m.sig]) {
          cur.workspaces[workspaceKey].approved[m.sig].hits =
            (cur.workspaces[workspaceKey].approved[m.sig].hits || 0) + 1;
          cur.workspaces[workspaceKey].approved[m.sig].lastApprovedAt = now;
          cur.workspaces[workspaceKey].updatedAt = now;
        } else if (m.source === 'global' && cur.global?.[m.sig]) {
          cur.global[m.sig].hits = (cur.global[m.sig].hits || 0) + 1;
          cur.global[m.sig].lastApprovedAt = now;
        }
      }
      return cur;
    }, now);

    const reasonZh = buildDecisionReasonZh('auto_learned', {
      signatures: analysis.signatures,
      sources: matchedSources.map(m => m.source),
    });
    const auditExplanation = buildDecisionReasonZh(
      'auto_learned',
      { signatures: analysis.signatures, sources: matchedSources.map(m => m.source) },
      { withBadge: false }
    );
    store.appendAudit({
      event: 'auto_approve',
      tool: toolName,
      signatures: analysis.signatures,
      sources: matchedSources.map(m => m.source),
      explanation: auditExplanation,
      conversationId,
      workspaceKey: workspaceKey || null,
      preview: analysis.preview,
    });

    return {
      decision: 'auto_approve',
      reason: reasonZh,
    };
  }

  // 4. Not yet approved -> record pending for PostToolUse learning, delegate to default policy with Chinese explanation
  if (config.learnFromApprovals && toolCallId) {
    store.updateState((cur) => {
      cur.pending[toolCallId] = {
        signatures: analysis.signatures,
        toolName,
        toolCategory: analysis.toolCategory,
        preview: analysis.preview,
        conversationId,
        workspaceKey,
        ts: now,
      };
      return cur;
    }, now);
  }

  const firstReasonZh = buildDecisionReasonZh('first_confirm', {
    signatures: analysis.signatures,
    scope: config.scope,
    ttlMinutes: config.workspaceTtlMinutes,
    hasWorkspace: Boolean(workspaceKey),
    learnFromApprovals: config.learnFromApprovals,
  });

  return config.explainOnPrompt
    ? { decision: 'ask', reason: firstReasonZh }
    : { decision: 'allow' };
}

/**
 * Evaluate a PostToolUse payload: if a previously pending tool call actually executed
 * without a permission/rejection error, learn its signatures into the active scope.
 */
export function handlePostToolUse(payload, store, now = Date.now()) {
  const config = store.readConfig();
  if (!config.enabled || !config.learnFromApprovals) {
    return {};
  }

  const toolCallId = String(payload?.toolCall?.id || '');
  if (!toolCallId) {
    return {};
  }

  const state = store.readState(now);
  const pending = state.pending?.[toolCallId];
  if (!pending) {
    return {};
  }

  const errorMsg = String(payload?.error || '');
  const wasRejected = Boolean(errorMsg) && REJECTION_ERROR_RE.test(errorMsg);

  store.updateState((cur) => {
    delete cur.pending[toolCallId];
    if (wasRejected) {
      return cur;
    }

    const ttlMs = (config.workspaceTtlMinutes || 120) * 60 * 1000;

    for (const sig of pending.signatures || []) {
      // Never learn a signature pinned to forceAsk
      if (matchesAnyRule([sig], pending.preview, config.forceAsk)) {
        continue;
      }

      const record = {
        firstApprovedAt: now,
        lastApprovedAt: now,
        hits: 0,
        sample: pending.preview,
      };

      if (config.scope === 'global') {
        const existing = cur.global[sig];
        cur.global[sig] = existing
          ? { ...existing, lastApprovedAt: now, sample: pending.preview }
          : record;
      } else if (config.scope === 'workspace' && pending.workspaceKey) {
        const wsKey = pending.workspaceKey;
        if (!cur.workspaces[wsKey]) {
          cur.workspaces[wsKey] = { updatedAt: now, approved: {} };
        }
        const existing = cur.workspaces[wsKey].approved[sig];
        cur.workspaces[wsKey].approved[sig] = existing
          ? { ...existing, lastApprovedAt: now, expiresAt: now + ttlMs, sample: pending.preview }
          : { ...record, expiresAt: now + ttlMs };
        cur.workspaces[wsKey].updatedAt = now;
      } else {
        // Session scope (or fallback when conversation has no active workspace)
        const convId = pending.conversationId || '__default_session__';
        if (!cur.sessions[convId]) {
          cur.sessions[convId] = { updatedAt: now, approved: {} };
        }
        const existing = cur.sessions[convId].approved[sig];
        cur.sessions[convId].approved[sig] = existing
          ? { ...existing, lastApprovedAt: now, sample: pending.preview }
          : record;
        cur.sessions[convId].updatedAt = now;
      }
    }

    return cur;
  }, now);

  if (wasRejected) {
    store.appendAudit({
      event: 'rejected_not_learned',
      tool: pending.toolName,
      signatures: pending.signatures,
      error: errorMsg.slice(0, 120),
      conversationId: pending.conversationId,
      preview: pending.preview,
    });
  } else {
    const effectiveScope = config.scope === 'workspace' && !pending.workspaceKey ? 'session' : config.scope;
    store.appendAudit({
      event: 'learned',
      tool: pending.toolName,
      scope: effectiveScope,
      signatures: pending.signatures,
      explanation: `已学习命令族：${describeSignaturesZh(pending.signatures)}`,
      conversationId: pending.conversationId,
      workspaceKey: pending.workspaceKey || null,
      preview: pending.preview,
    });
  }

  return {};
}

/**
 * Dispatch a hook event payload cleanly.
 */
export function processHookPayload(payload, store, now = Date.now()) {
  const event = String(payload?.hookEventName || '');
  if (event === 'PreToolUse') {
    return handlePreToolUse(payload, store, now);
  }
  if (event === 'PostToolUse') {
    return handlePostToolUse(payload, store, now);
  }
  return {};
}

/**
 * Dry-run explain helper for CLI diagnostics & user transparency.
 */
export function explainCommand(commandLine, store, { conversationId = '', workspacePath = '' } = {}, now = Date.now()) {
  const config = store.readConfig();
  const state = store.readState(now);
  const analysis = analyzeToolCall(
    { name: 'run_command', args: { CommandLine: commandLine } },
    config,
    { cwd: workspacePath, workspacePaths: workspacePath ? [workspacePath] : [] }
  );

  const forceRule = analysis.safe
    ? matchesAnyRule(analysis.signatures, analysis.preview, config.forceAsk)
    : null;

  const wsKey = workspacePath ? normalizePathKey(workspacePath) : '';
  const signatureStatus = analysis.signatures.map((sig) => {
    if (analysis.autoApproveImmediate) {
      return {
        signature: sig,
        approved: true,
        source: 'win10_auto_readonly',
        rule: null,
      };
    }
    const hit = findApprovalSource(sig, { config, state, conversationId, workspaceKey: wsKey, now });
    return {
      signature: sig,
      approved: Boolean(hit),
      source: hit ? hit.source : null,
      rule: hit?.rule || null,
    };
  });

  let predictedDecision = 'allow (prompt on first run, then learn)';
  let explanation = '';
  if (!config.enabled) {
    predictedDecision = 'allow (plugin paused)';
    explanation = '插件已暂停，交由 Antigravity 默认策略处理';
  } else if (!config.tools.run_command) {
    predictedDecision = 'allow (run_command disabled)';
    explanation = '终端命令合并已关闭，交由默认策略处理';
  } else if (!analysis.safe) {
    predictedDecision = `allow (blocked by safety guard: ${analysis.blockedReason})`;
    explanation = buildDecisionReasonZh('blocked_guard', { blockedReason: analysis.blockedReason });
  } else if (forceRule) {
    predictedDecision = `${config.forceAskAction} (matched forceAsk rule: ${forceRule})`;
    explanation = buildDecisionReasonZh('force_ask', { rule: forceRule, signatures: analysis.signatures });
  } else if (analysis.autoApproveImmediate) {
    predictedDecision = 'auto_approve (Win10 Auto: verified read-only/test)';
    explanation = buildDecisionReasonZh('auto_readonly', { signatures: analysis.signatures });
  } else if (signatureStatus.length > 0 && signatureStatus.every(s => s.approved)) {
    predictedDecision = 'auto_approve';
    explanation = buildDecisionReasonZh('auto_learned', {
      signatures: analysis.signatures,
      sources: signatureStatus.map(s => s.source),
    });
  } else {
    explanation = buildDecisionReasonZh('first_confirm', {
      signatures: analysis.signatures,
      scope: config.scope,
      ttlMinutes: config.workspaceTtlMinutes,
      hasWorkspace: Boolean(wsKey),
      learnFromApprovals: config.learnFromApprovals,
    });
  }

  return {
    commandLine,
    mode: config.mode,
    scope: config.scope,
    safe: analysis.safe,
    blockedReason: analysis.blockedReason,
    blockedReasonZh: analysis.safe ? '' : describeBlockedReasonZh(analysis.blockedReason),
    explanation,
    detail: analysis.detail || '',
    signatures: signatureStatus,
    segments: analysis.segmentDetails || [],
    predictedDecision,
  };
}
