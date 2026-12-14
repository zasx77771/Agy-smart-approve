/**
 * Core PreToolUse / PostToolUse decision engine for agy-smart-approve.
 * Pure, deterministic, and side-effect isolated via injected store & clock.
 */

import path from 'node:path';
import {
  analyzeToolCall,
  isSubtreeEligibleDir,
  matchUserPattern,
  normalizePathKey,
} from './matcher.mjs';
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

function findExactApprovalSource(signature, { config, state, conversationId, workspaceKey, now }) {
  // 1. Persistent user allow rules
  for (const pat of config.persistentAllow || []) {
    if (matchUserPattern(signature, pat)) {
      return { source: 'persistent', matchedSig: signature, rule: pat };
    }
  }

  // 2. Active scope lookup
  if (config.scope === 'global') {
    if (state.global?.[signature]) {
      return { source: 'global', matchedSig: signature, record: state.global[signature] };
    }
  }

  if (workspaceKey && (config.scope === 'workspace' || config.scope === 'global')) {
    const wsRec = state.workspaces?.[workspaceKey]?.approved?.[signature];
    if (wsRec && (!wsRec.expiresAt || wsRec.expiresAt > now)) {
      return { source: 'workspace', matchedSig: signature, record: wsRec };
    }
  }

  // Always check current session as well (session approvals stay active in session/workspace/global)
  if (conversationId) {
    const sessRec = state.sessions?.[conversationId]?.approved?.[signature];
    if (sessRec) {
      return { source: 'session', matchedSig: signature, record: sessRec };
    }
  }

  return null;
}

function findApprovalSource(signature, ctx) {
  const exact = findExactApprovalSource(signature, ctx);
  if (exact) return exact;

  // Subtree inheritance for external file policies (`subtree` / `auto_read`):
  // if an eligible ancestor directory was approved for the same read/write action, inherit it.
  const filePolicy = ctx.config?.filePolicy || 'subtree';
  if (filePolicy === 'subtree' || filePolicy === 'auto_read') {
    const m = String(signature || '').match(/^(file:(?:read|write):)(.+)$/);
    if (m) {
      const prefix = m[1];
      let cur = m[2];
      while (cur) {
        const parent = path.posix.dirname(cur);
        if (!parent || parent === cur || parent === '.') break;
        if (!isSubtreeEligibleDir(parent)) break;
        const ancestorSig = `${prefix}${parent}`;
        const hit = findExactApprovalSource(ancestorSig, ctx);
        if (hit) {
          return {
            ...hit,
            source: `${hit.source}_subtree`,
            baseSource: hit.source,
            matchedSig: ancestorSig,
          };
        }
        cur = parent;
      }
    }
  }

  return null;
}

function findCrossRepoApproval(candidates, ctx) {
  if (!Array.isArray(candidates) || candidates.length === 0) return null;
  for (const cand of candidates) {
    const hit = findExactApprovalSource(cand.crossSig, ctx);
    if (hit) {
      return {
        ...hit,
        source: hit.source === 'persistent' ? 'persistent' : `${hit.source}_cross_repo`,
        baseSource: hit.source,
        matchedSig: cand.crossSig,
        crossCandidate: cand,
      };
    }
  }
  return null;
}

function findPendingCrossRepoPromotion(candidates, { config, state, conversationId, workspaceKey, now }) {
  if (!Array.isArray(candidates) || candidates.length === 0) return null;
  const buckets = [];
  if (config.scope === 'global' && state.globalCrossFileSeen) {
    buckets.push(state.globalCrossFileSeen);
  }
  if (workspaceKey && (config.scope === 'workspace' || config.scope === 'global')) {
    const wsSeen = state.workspaces?.[workspaceKey]?.crossFileSeen;
    if (wsSeen) buckets.push(wsSeen);
  }
  if (conversationId) {
    const sessSeen = state.sessions?.[conversationId]?.crossFileSeen;
    if (sessSeen) buckets.push(sessSeen);
  }

  for (const cand of candidates) {
    for (const seenMap of buckets) {
      const rec = seenMap?.[cand.crossSig];
      if (!rec || (rec.expiresAt && rec.expiresAt <= now)) continue;
      const repos = Array.isArray(rec.repos) ? rec.repos : [];
      if (repos.some((r) => r && r !== cand.repoDir)) {
        return cand;
      }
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
  if (
    (toolName === 'call_mcp_tool' || toolName.startsWith('mcp_') || toolName === 'list_resources' || toolName === 'read_resource') &&
    !config.tools?.mcp
  ) {
    return { decision: 'allow' };
  }

  const analysis = analyzeToolCall(toolCall, config, {
    cwd: payload?.cwd || '',
    workspacePaths: Array.isArray(payload?.workspacePaths) ? payload.workspacePaths : [],
    artifactDirectoryPath: payload?.artifactDirectoryPath || '',
  });
  if (!isToolCategoryEnabled(analysis.toolCategory, config)) {
    return { decision: 'allow' };
  }

  // 0. Pass-through (e.g. files inside active workspace or conversation artifact directory)
  if (analysis.passThrough) {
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
    store.appendAudit({
      event: 'blocked_guard',
      tool: toolName,
      reason: analysis.blockedReason,
      explanation: auditExplanation,
      conversationId,
      workspaceKey: workspaceKey || null,
      preview: analysis.preview,
    });
    return config.explainOnPrompt
      ? { decision: 'ask', reason: reasonZh }
      : { decision: 'allow' };
  }

  // 2. Explicit forceAsk rule -> always prompt, never learn (overrides Win10 auto mode too!)
  const crossSigs = (analysis.crossRepoCandidates || []).map((c) => c.crossSig);
  const ruleCheckSigs = [
    ...analysis.signatures,
    ...(analysis.rawSignature ? [analysis.rawSignature] : []),
    ...crossSigs,
  ];
  const forceRule = matchesAnyRule(ruleCheckSigs, analysis.preview, config.forceAsk);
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
    let hit = findApprovalSource(sig, { config, state, conversationId, workspaceKey, now });
    if (!hit && analysis.rawSignature && sig === analysis.signatures[0] && analysis.rawSignature !== sig) {
      hit = findApprovalSource(analysis.rawSignature, { config, state, conversationId, workspaceKey, now });
    }
    if (!hit && sig === analysis.signatures[0] && analysis.crossRepoCandidates?.length > 0) {
      hit = findCrossRepoApproval(analysis.crossRepoCandidates, { config, state, conversationId, workspaceKey, now });
    }
    if (!hit) {
      allApproved = false;
      break;
    }
    matchedSources.push({ sig, ...hit });
  }

  if (allApproved) {
    // Update hit counters and slide workspace TTL expiration on active use
    const ttlMs = (config.workspaceTtlMinutes || 120) * 60 * 1000;
    store.updateState((cur) => {
      for (const m of matchedSources) {
        const srcKind = m.baseSource || m.source;
        const targetSig = m.matchedSig || m.sig;
        if (srcKind === 'session' && cur.sessions?.[conversationId]?.approved?.[targetSig]) {
          cur.sessions[conversationId].approved[targetSig].hits =
            (cur.sessions[conversationId].approved[targetSig].hits || 0) + 1;
          cur.sessions[conversationId].approved[targetSig].lastApprovedAt = now;
          cur.sessions[conversationId].updatedAt = now;
        } else if (srcKind === 'workspace' && workspaceKey && cur.workspaces?.[workspaceKey]?.approved?.[targetSig]) {
          cur.workspaces[workspaceKey].approved[targetSig].hits =
            (cur.workspaces[workspaceKey].approved[targetSig].hits || 0) + 1;
          cur.workspaces[workspaceKey].approved[targetSig].lastApprovedAt = now;
          cur.workspaces[workspaceKey].approved[targetSig].expiresAt = now + ttlMs;
          cur.workspaces[workspaceKey].updatedAt = now;
        } else if (srcKind === 'global' && cur.global?.[targetSig]) {
          cur.global[targetSig].hits = (cur.global[targetSig].hits || 0) + 1;
          cur.global[targetSig].lastApprovedAt = now;
        }
      }
      return cur;
    }, now);

    const displaySigs = matchedSources.map((m) =>
      String(m.matchedSig || '').startsWith('file:read-cross:') ? m.matchedSig : m.sig
    );
    const reasonZh = buildDecisionReasonZh('auto_learned', {
      signatures: displaySigs,
      sources: matchedSources.map(m => m.source),
    });
    const auditExplanation = buildDecisionReasonZh(
      'auto_learned',
      { signatures: displaySigs, sources: matchedSources.map(m => m.source) },
      { withBadge: false }
    );
    store.appendAudit({
      event: 'auto_approve',
      tool: toolName,
      signatures: displaySigs,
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
  const pendingCrossPromotion = config.learnFromApprovals
    ? findPendingCrossRepoPromotion(analysis.crossRepoCandidates, { config, state, conversationId, workspaceKey, now })
    : null;

  if (config.learnFromApprovals && toolCallId) {
    store.updateState((cur) => {
      cur.pending[toolCallId] = {
        signatures: analysis.signatures,
        toolName,
        toolCategory: analysis.toolCategory,
        anchorKind: analysis.anchorKind || null,
        crossRepoCandidates: analysis.crossRepoCandidates || [],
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
    anchorKind: analysis.anchorKind || null,
    willPromoteCrossSig: pendingCrossPromotion?.crossSig || null,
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
  const promotedCrossSigs = [];

  store.updateState((cur) => {
    delete cur.pending[toolCallId];
    if (wasRejected) {
      return cur;
    }

    const ttlMs = (config.workspaceTtlMinutes || 120) * 60 * 1000;

    const writeApprovedSig = (sig) => {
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
    };

    for (const sig of pending.signatures || []) {
      // Never learn a signature pinned to forceAsk
      if (matchesAnyRule([sig], pending.preview, config.forceAsk)) {
        continue;
      }
      writeApprovedSig(sig);
    }

    // Track cross-repo same-file read candidates; auto-promote once 2 distinct sibling repos are approved
    if (Array.isArray(pending.crossRepoCandidates) && pending.crossRepoCandidates.length > 0) {
      let seenContainer;
      let approvedBucket;
      if (config.scope === 'global') {
        if (!cur.globalCrossFileSeen || typeof cur.globalCrossFileSeen !== 'object') {
          cur.globalCrossFileSeen = {};
        }
        seenContainer = cur.globalCrossFileSeen;
        approvedBucket = cur.global;
      } else if (config.scope === 'workspace' && pending.workspaceKey) {
        const wsKey = pending.workspaceKey;
        if (!cur.workspaces[wsKey]) {
          cur.workspaces[wsKey] = { updatedAt: now, approved: {} };
        }
        if (!cur.workspaces[wsKey].crossFileSeen || typeof cur.workspaces[wsKey].crossFileSeen !== 'object') {
          cur.workspaces[wsKey].crossFileSeen = {};
        }
        seenContainer = cur.workspaces[wsKey].crossFileSeen;
        approvedBucket = cur.workspaces[wsKey].approved;
      } else {
        const convId = pending.conversationId || '__default_session__';
        if (!cur.sessions[convId]) {
          cur.sessions[convId] = { updatedAt: now, approved: {} };
        }
        if (!cur.sessions[convId].crossFileSeen || typeof cur.sessions[convId].crossFileSeen !== 'object') {
          cur.sessions[convId].crossFileSeen = {};
        }
        seenContainer = cur.sessions[convId].crossFileSeen;
        approvedBucket = cur.sessions[convId].approved;
      }

      for (const cand of pending.crossRepoCandidates) {
        if (!cand?.crossSig || !cand?.repoDir) continue;
        if (matchesAnyRule([cand.crossSig], pending.preview, config.forceAsk)) continue;

        const existing = seenContainer[cand.crossSig];
        const repos = new Set(Array.isArray(existing?.repos) ? existing.repos : []);
        repos.add(cand.repoDir);
        const repoList = [...repos];

        seenContainer[cand.crossSig] =
          config.scope === 'workspace' && pending.workspaceKey
            ? { repos: repoList, updatedAt: now, expiresAt: now + ttlMs }
            : { repos: repoList, updatedAt: now };

        if (repoList.length >= 2) {
          const wasAlreadyApproved = Boolean(approvedBucket?.[cand.crossSig]);
          writeApprovedSig(cand.crossSig);
          if (!wasAlreadyApproved) {
            promotedCrossSigs.push(cand.crossSig);
          }
        }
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
    const learnedSigs = [...(pending.signatures || []), ...promotedCrossSigs];
    const learnedPrefix =
      pending.toolCategory === 'files'
        ? pending.anchorKind === 'repo'
          ? '已学习外部仓库只读根：'
          : pending.anchorKind === 'tool_root'
            ? '已学习外部工具只读根：'
            : pending.anchorKind === 'project'
              ? '已学习外部项目只读根：'
              : '已学习文件目录：'
        : pending.toolCategory === 'mcp'
          ? '已学习 MCP 工具：'
          : '已学习命令族：';
    store.appendAudit({
      event: 'learned',
      tool: pending.toolName,
      scope: effectiveScope,
      signatures: learnedSigs,
      explanation: `${learnedPrefix}${describeSignaturesZh(learnedSigs)}`,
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
 * Dry-run explain helper for any supported tool call (run_command, files, MCP).
 */
export function explainToolCall(toolCall, store, { conversationId = '', workspacePath = '', artifactDirectoryPath = '' } = {}, now = Date.now()) {
  const config = store.readConfig();
  const state = store.readState(now);
  const analysis = analyzeToolCall(toolCall, config, {
    cwd: workspacePath,
    workspacePaths: workspacePath ? [workspacePath] : [],
    artifactDirectoryPath,
  });

  const crossSigs = (analysis.crossRepoCandidates || []).map((c) => c.crossSig);
  const ruleCheckSigs = [
    ...analysis.signatures,
    ...(analysis.rawSignature ? [analysis.rawSignature] : []),
    ...crossSigs,
  ];
  const forceRule = analysis.safe && !analysis.passThrough
    ? matchesAnyRule(ruleCheckSigs, analysis.preview, config.forceAsk)
    : null;

  const wsKey = workspacePath ? normalizePathKey(workspacePath) : '';
  const signatureStatus = analysis.signatures.map((sig, idx) => {
    if (analysis.autoApproveImmediate) {
      return {
        signature: sig,
        approved: true,
        source: 'win10_auto_readonly',
        rule: null,
      };
    }
    let hit = findApprovalSource(sig, { config, state, conversationId, workspaceKey: wsKey, now });
    if (!hit && idx === 0 && analysis.rawSignature && analysis.rawSignature !== sig) {
      hit = findApprovalSource(analysis.rawSignature, { config, state, conversationId, workspaceKey: wsKey, now });
    }
    if (!hit && idx === 0 && analysis.crossRepoCandidates?.length > 0) {
      hit = findCrossRepoApproval(analysis.crossRepoCandidates, { config, state, conversationId, workspaceKey: wsKey, now });
    }
    return {
      signature: hit && String(hit.matchedSig || '').startsWith('file:read-cross:') ? hit.matchedSig : sig,
      approved: Boolean(hit),
      source: hit ? hit.source : null,
      rule: hit?.rule || null,
    };
  });

  const categoryEnabled = isToolCategoryEnabled(analysis.toolCategory, config);
  let predictedDecision = 'ask (prompt on first run, then learn)';
  let explanation = '';
  if (!config.enabled) {
    predictedDecision = 'allow (plugin paused)';
    explanation = '插件已暂停，交由 Antigravity 默认策略处理';
  } else if (!categoryEnabled) {
    predictedDecision = `allow (${analysis.toolCategory} disabled)`;
    explanation = `${analysis.toolCategory} 合并策略已关闭，交由默认策略处理`;
  } else if (analysis.passThrough) {
    predictedDecision = 'allow (in-workspace pass-through)';
    explanation = '工作区或当前对话产物目录内文件，零干扰直接交由 Antigravity 原生放行';
  } else if (!analysis.safe) {
    predictedDecision = `${config.explainOnPrompt ? 'ask' : 'allow'} (blocked by safety guard: ${analysis.blockedReason})`;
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
      signatures: signatureStatus.map(s => s.signature),
      sources: signatureStatus.map(s => s.source),
    });
  } else {
    const pendingCross = config.learnFromApprovals
      ? findPendingCrossRepoPromotion(analysis.crossRepoCandidates, { config, state, conversationId, workspaceKey: wsKey, now })
      : null;
    explanation = buildDecisionReasonZh('first_confirm', {
      signatures: analysis.signatures,
      anchorKind: analysis.anchorKind || null,
      willPromoteCrossSig: pendingCross?.crossSig || null,
      scope: config.scope,
      ttlMinutes: config.workspaceTtlMinutes,
      hasWorkspace: Boolean(wsKey),
      learnFromApprovals: config.learnFromApprovals,
    });
  }

  return {
    toolName: String(toolCall?.name || ''),
    toolCategory: analysis.toolCategory,
    preview: analysis.preview,
    mode: config.mode,
    scope: config.scope,
    filePolicy: config.filePolicy,
    mcpPolicy: config.mcpPolicy,
    anchorKind: analysis.anchorKind || null,
    rawSignature: analysis.rawSignature || null,
    crossRepoCandidates: analysis.crossRepoCandidates || [],
    safe: analysis.safe,
    passThrough: Boolean(analysis.passThrough),
    blockedReason: analysis.blockedReason,
    blockedReasonZh: analysis.safe ? '' : describeBlockedReasonZh(analysis.blockedReason),
    explanation,
    detail: analysis.detail || '',
    signatures: signatureStatus,
    segments: analysis.segmentDetails || [],
    predictedDecision,
  };
}

/**
 * Dry-run explain helper for CLI diagnostics & user transparency (run_command).
 */
export function explainCommand(commandLine, store, { conversationId = '', workspacePath = '' } = {}, now = Date.now()) {
  const res = explainToolCall(
    { name: 'run_command', args: { CommandLine: commandLine } },
    store,
    { conversationId, workspacePath },
    now
  );
  return {
    commandLine,
    ...res,
  };
}
