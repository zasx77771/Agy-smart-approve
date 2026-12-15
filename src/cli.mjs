#!/usr/bin/env node
/**
 * Management CLI for agy-smart-approve.
 * Inspect status, learned signatures, persistent allow/force-ask rules, audit logs, and explain commands.
 */

import { createStore } from './state_store.mjs';
import { explainCommand, explainCommandAsync, explainToolCall } from './engine.mjs';
import { analyzeToolCall } from './matcher.mjs';
import { listSnapshots, rollbackToSnapshot } from './git_snapshot.mjs';

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function parseBoolFlag(val) {
  const s = String(val).toLowerCase();
  if (['on', 'true', '1', 'yes', 'enable', 'enabled'].includes(s)) return true;
  if (['off', 'false', '0', 'no', 'disable', 'disabled'].includes(s)) return false;
  return null;
}

/**
 * Resolve friendly user inputs like `git diff` or `pytest` into canonical signature keys (`cmd:git:diff`, `cmd:pytest`).
 */
function normalizeRuleInput(raw, config) {
  const s = String(raw || '').trim();
  if (!s) return { rule: '', note: '' };
  if (/^(?:cmd:|file:|mcp:|regex:)/i.test(s)) {
    return { rule: s, note: '' };
  }
  if (s.includes('*')) {
    return { rule: s.startsWith('cmd:') ? s : `cmd:${s}`, note: `normalized from "${s}"` };
  }
  const analysis = analyzeToolCall(
    { name: 'run_command', args: { CommandLine: s } },
    { ...config, mode: config.mode === 'strict' ? 'balanced' : config.mode }
  );
  if (analysis.safe && analysis.signatures.length === 1) {
    return { rule: analysis.signatures[0], note: `resolved from "${s}"` };
  }
  return { rule: s, note: '' };
}

function fmtTime(ms) {
  if (!ms) return '-';
  return new Date(ms).toLocaleString();
}

function printHelp() {
  console.log(`agy-smart-approve CLI

Usage:
  node src/cli.mjs status [--json]
  node src/cli.mjs list [--json]
  node src/cli.mjs allow <signature-or-command>
  node src/cli.mjs unallow <signature-or-command>
  node src/cli.mjs force-ask <signature-or-command>
  node src/cli.mjs unforce-ask <signature-or-command>
  node src/cli.mjs never <pattern>
  node src/cli.mjs unnever <pattern>
  node src/cli.mjs config [--mode auto|strict|balanced|relaxed] [--scope workspace|session|global] [--ttl <min>] [--file-policy subtree|auto_read|parent|readonly_only] [--mcp-policy tiered|conservative|server] [--files on|off] [--mcp on|off] [--cmd on|off] [--learn on|off] [--explain on|off] [--ai-review on|off] [--ai-provider ollama|openai] [--ai-url <url>] [--ai-model <model>] [--ai-key <key>] [--ai-timeout <ms>] [--ai-allow-write on|off] [--snapshot on|off] [--snapshot-only-auto on|off]
  node src/cli.mjs pause | resume
  node src/cli.mjs clear [--session <id> | --workspace | --global | --all]
  node src/cli.mjs audit [--limit 20] [--json]
  node src/cli.mjs snapshots [--limit 15] [--workspace <path>] [--json]
  node src/cli.mjs rollback [latest|<snapshot-id>] [--dry-run] [--force] [--workspace <path>] [--json]
  node src/cli.mjs explain "<command>" [--ai] [--session <id>] [--workspace <path>] [--json]
  node src/cli.mjs explain --file "<path>" [--action read|write|edit] [--session <id>] [--workspace <path>] [--json]
  node src/cli.mjs explain --mcp "<server>/<tool>" [--session <id>] [--workspace <path>] [--json]
`);
}

async function main() {
  const { positional, flags } = parseFlags(process.argv.slice(2));
  const cmd = (positional[0] || 'status').toLowerCase();
  const store = createStore();
  const asJson = Boolean(flags.json);

  if (cmd === 'help' || cmd === '-h' || flags.help) {
    printHelp();
    return;
  }

  if (cmd === 'status') {
    const config = store.readConfig();
    const state = store.readState();
    const sessionCount = Object.keys(state.sessions).length;
    const learnedSessionSigs = Object.values(state.sessions).reduce(
      (sum, s) => sum + Object.keys(s.approved || {}).length,
      0
    );
    const learnedWsSigs = Object.values(state.workspaces).reduce(
      (sum, w) => sum + Object.keys(w.approved || {}).length,
      0
    );
    const learnedGlobalSigs = Object.keys(state.global || {}).length;

    const summary = {
      dataDir: store.dataDir,
      enabled: config.enabled,
      mode: config.mode,
      scope: config.scope,
      workspaceTtlMinutes: config.workspaceTtlMinutes,
      learnFromApprovals: config.learnFromApprovals,
      explainOnPrompt: config.explainOnPrompt,
      filePolicy: config.filePolicy,
      mcpPolicy: config.mcpPolicy,
      tools: config.tools,
      semanticReview: {
        ...config.semanticReview,
        apiKey: config.semanticReview?.apiKey ? '***' : '',
      },
      snapshot: config.snapshot,
      snapshotCount: listSnapshots(store, { limit: 200 }).length,
      persistentAllowCount: config.persistentAllow.length,
      forceAskCount: config.forceAsk.length,
      neverAutoApproveCount: config.neverAutoApprove.length,
      activeSessions: sessionCount,
      learnedSignatures: {
        sessions: learnedSessionSigs,
        workspaces: learnedWsSigs,
        global: learnedGlobalSigs,
      },
    };

    if (asJson) {
      console.log(JSON.stringify(summary, null, 2));
      return;
    }

    console.log(`agy-smart-approve (${config.enabled ? 'ACTIVE' : 'PAUSED'})`);
    console.log(`  Data Dir    : ${store.dataDir}`);
    console.log(`  Mode        : ${config.mode}`);
    console.log(`  Scope       : ${config.scope}${config.scope === 'workspace' ? ` (TTL ${config.workspaceTtlMinutes}m)` : ''}`);
    console.log(`  Auto-Learn  : ${config.learnFromApprovals ? 'on' : 'off'}`);
    console.log(`  Auto-Explain: ${config.explainOnPrompt ? 'on' : 'off'}`);
    console.log(`  File Policy : ${config.filePolicy} (files=${config.tools.files ? 'on' : 'off'})`);
    console.log(`  MCP Policy  : ${config.mcpPolicy} (mcp=${config.tools.mcp ? 'on' : 'off'})`);
    console.log(`  Tools       : run_command=${config.tools.run_command ? 'on' : 'off'}, files=${config.tools.files ? 'on' : 'off'}, mcp=${config.tools.mcp ? 'on' : 'off'}`);
    console.log(
      `  AI Review   : ${config.semanticReview.enabled ? 'on' : 'off'} (${config.semanticReview.provider} / ${config.semanticReview.model}, timeout=${config.semanticReview.timeoutMs}ms, allowWrite=${config.semanticReview.allowWriteAutoApprove ? 'on' : 'off'})`
    );
    console.log(
      `  Git Snapshot: ${config.snapshot.enabled ? 'on' : 'off'} (saved=${summary.snapshotCount}, max=${config.snapshot.maxSnapshots}, onlyOnAuto=${config.snapshot.onlyOnAutoApprove ? 'on' : 'off'})`
    );
    console.log(`  Rules       : persistentAllow=${config.persistentAllow.length}, forceAsk=${config.forceAsk.length}, neverAutoApprove=${config.neverAutoApprove.length}`);
    console.log(`  Learned     : sessions=${learnedSessionSigs} (across ${sessionCount} conv), workspaces=${learnedWsSigs}, global=${learnedGlobalSigs}`);
    return;
  }

  if (cmd === 'list') {
    const config = store.readConfig();
    const state = store.readState();
    if (asJson) {
      console.log(JSON.stringify({ config, state }, null, 2));
      return;
    }

    console.log('=== Persistent Allow Rules ===');
    if (config.persistentAllow.length === 0) console.log('  (none)');
    for (const r of config.persistentAllow) console.log(`  - ${r}`);

    console.log('\n=== Force-Ask Rules ===');
    if (config.forceAsk.length === 0) console.log('  (none)');
    for (const r of config.forceAsk) console.log(`  - ${r}`);

    console.log('\n=== Never-Auto-Approve Patterns ===');
    if (config.neverAutoApprove.length === 0) console.log('  (none)');
    for (const r of config.neverAutoApprove) console.log(`  - ${r}`);

    console.log('\n=== Learned (Sessions) ===');
    const sessEntries = Object.entries(state.sessions);
    if (sessEntries.length === 0) console.log('  (none)');
    for (const [convId, sess] of sessEntries) {
      console.log(`  Session ${convId.slice(0, 12)}... (updated ${fmtTime(sess.updatedAt)}):`);
      for (const [sig, rec] of Object.entries(sess.approved || {})) {
        console.log(`    - ${sig} [hits=${rec.hits || 0}] sample="${rec.sample || ''}"`);
      }
    }

    console.log('\n=== Learned (Workspaces) ===');
    const wsEntries = Object.entries(state.workspaces);
    if (wsEntries.length === 0) console.log('  (none)');
    for (const [wsKey, ws] of wsEntries) {
      console.log(`  Workspace ${wsKey}:`);
      for (const [sig, rec] of Object.entries(ws.approved || {})) {
        console.log(`    - ${sig} [hits=${rec.hits || 0}, expires=${fmtTime(rec.expiresAt)}] sample="${rec.sample || ''}"`);
      }
    }

    console.log('\n=== Learned (Global) ===');
    const globalEntries = Object.entries(state.global || {});
    if (globalEntries.length === 0) console.log('  (none)');
    for (const [sig, rec] of globalEntries) {
      console.log(`  - ${sig} [hits=${rec.hits || 0}] sample="${rec.sample || ''}"`);
    }
    return;
  }

  if (cmd === 'pause' || cmd === 'resume') {
    const enabled = cmd === 'resume';
    store.updateConfig((c) => {
      c.enabled = enabled;
      return c;
    });
    console.log(`agy-smart-approve is now ${enabled ? 'ACTIVE' : 'PAUSED'}.`);
    return;
  }

  if (cmd === 'allow' || cmd === 'unallow' || cmd === 'force-ask' || cmd === 'unforce-ask' || cmd === 'never' || cmd === 'unnever') {
    const rawInput = positional.slice(1).join(' ').trim();
    if (!rawInput) {
      console.error(`Missing argument for "${cmd}".`);
      process.exit(1);
    }
    const config = store.readConfig();
    const isNever = cmd === 'never' || cmd === 'unnever';
    const { rule, note } = isNever ? { rule: rawInput, note: '' } : normalizeRuleInput(rawInput, config);
    const field = cmd.includes('force-ask') ? 'forceAsk' : isNever ? 'neverAutoApprove' : 'persistentAllow';
    const isAdd = !cmd.startsWith('un');

    store.updateConfig((c) => {
      const list = new Set(c[field] || []);
      if (isAdd) {
        list.add(rule);
      } else {
        list.delete(rule);
        list.delete(rawInput);
      }
      c[field] = [...list];
      return c;
    });
    console.log(`${isAdd ? 'Added' : 'Removed'} ${field}: ${rule}${note ? ` (${note})` : ''}`);
    return;
  }

  if (cmd === 'config') {
    const updated = store.updateConfig((c) => {
      if (flags.mode && ['auto', 'strict', 'balanced', 'relaxed'].includes(String(flags.mode))) {
        c.mode = String(flags.mode);
      }
      if (flags.scope && ['session', 'workspace', 'global'].includes(String(flags.scope))) {
        c.scope = String(flags.scope);
      }
      if (flags.ttl !== undefined) {
        const ttl = Number(flags.ttl);
        if (Number.isFinite(ttl) && ttl > 0) c.workspaceTtlMinutes = Math.floor(ttl);
      }
      if (flags['file-policy'] && ['subtree', 'auto_read', 'parent', 'readonly_only'].includes(String(flags['file-policy']))) {
        c.filePolicy = String(flags['file-policy']);
      }
      if (flags['mcp-policy'] && ['tiered', 'conservative', 'server'].includes(String(flags['mcp-policy']))) {
        c.mcpPolicy = String(flags['mcp-policy']);
      }
      if (flags.files !== undefined) {
        const b = parseBoolFlag(flags.files);
        if (b !== null) c.tools.files = b;
      }
      if (flags.mcp !== undefined) {
        const b = parseBoolFlag(flags.mcp);
        if (b !== null) c.tools.mcp = b;
      }
      if (flags.cmd !== undefined) {
        const b = parseBoolFlag(flags.cmd);
        if (b !== null) c.tools.run_command = b;
      }
      if (flags.learn !== undefined) {
        const b = parseBoolFlag(flags.learn);
        if (b !== null) c.learnFromApprovals = b;
      }
      if (flags.explain !== undefined) {
        const b = parseBoolFlag(flags.explain);
        if (b !== null) c.explainOnPrompt = b;
      }
      if (flags['ai-review'] !== undefined) {
        const b = parseBoolFlag(flags['ai-review']);
        if (b !== null) c.semanticReview.enabled = b;
      }
      if (flags['ai-provider'] && ['ollama', 'openai'].includes(String(flags['ai-provider']).toLowerCase())) {
        const prov = String(flags['ai-provider']).toLowerCase();
        c.semanticReview.provider = prov;
        if (!flags['ai-url']) {
          c.semanticReview.baseUrl = prov === 'openai' ? 'https://api.openai.com/v1' : 'http://127.0.0.1:11434';
        }
        if (!flags['ai-model']) {
          c.semanticReview.model = prov === 'openai' ? 'gpt-4o-mini' : 'qwen2.5-coder:3b';
        }
      }
      if (typeof flags['ai-url'] === 'string' && flags['ai-url'].trim()) {
        c.semanticReview.baseUrl = flags['ai-url'].trim();
      }
      if (typeof flags['ai-model'] === 'string' && flags['ai-model'].trim()) {
        c.semanticReview.model = flags['ai-model'].trim();
      }
      if (typeof flags['ai-key'] === 'string') {
        c.semanticReview.apiKey = flags['ai-key'].trim();
      }
      if (flags['ai-timeout'] !== undefined) {
        const ms = Number(flags['ai-timeout']);
        if (Number.isFinite(ms) && ms >= 500) c.semanticReview.timeoutMs = Math.min(6000, Math.floor(ms));
      }
      if (flags['ai-allow-write'] !== undefined) {
        const b = parseBoolFlag(flags['ai-allow-write']);
        if (b !== null) c.semanticReview.allowWriteAutoApprove = b;
      }
      if (flags.snapshot !== undefined) {
        const b = parseBoolFlag(flags.snapshot);
        if (b !== null) c.snapshot.enabled = b;
      }
      if (flags['snapshot-only-auto'] !== undefined) {
        const b = parseBoolFlag(flags['snapshot-only-auto']);
        if (b !== null) c.snapshot.onlyOnAutoApprove = b;
      }
      return c;
    });
    const sanitized = {
      ...updated,
      semanticReview: {
        ...updated.semanticReview,
        apiKey: updated.semanticReview?.apiKey ? '***' : '',
      },
    };
    console.log(JSON.stringify(sanitized, null, 2));
    return;
  }

  if (cmd === 'clear') {
    store.updateState((s) => {
      if (flags.all || (!flags.session && !flags.workspace && !flags.global)) {
        s.pending = {};
        s.sessions = {};
        s.workspaces = {};
        s.global = {};
        delete s.globalCrossFileSeen;
      } else {
        if (flags.session === true) {
          s.sessions = {};
        } else if (typeof flags.session === 'string') {
          delete s.sessions[flags.session];
        }
        if (flags.workspace) s.workspaces = {};
        if (flags.global) {
          s.global = {};
          delete s.globalCrossFileSeen;
        }
      }
      return s;
    });
    console.log('Cleared learned approval cache.');
    return;
  }

  if (cmd === 'audit') {
    const limit = Number(flags.limit) > 0 ? Number(flags.limit) : 20;
    const rows = store.readAudit(limit);
    if (asJson) {
      console.log(JSON.stringify(rows, null, 2));
      return;
    }
    if (rows.length === 0) {
      console.log('No audit entries yet.');
      return;
    }
    for (const r of rows) {
      const sigs = Array.isArray(r.signatures) ? r.signatures.join(', ') : r.reason || '';
      const exp = r.explanation ? ` | ${r.explanation}` : '';
      console.log(`[${r.ts || '-'}] ${r.event || 'event'} | ${r.tool || '-'} | ${sigs}${exp} | ${r.preview || ''}`);
    }
    return;
  }

  if (cmd === 'snapshots') {
    const limit = Number(flags.limit) > 0 ? Number(flags.limit) : 15;
    const repoRoot = typeof flags.workspace === 'string' ? flags.workspace : '';
    const rows = listSnapshots(store, { repoRoot, limit });
    if (asJson) {
      console.log(JSON.stringify(rows, null, 2));
      return;
    }
    if (rows.length === 0) {
      console.log('No workspace snapshots recorded yet. Enable with: config --snapshot on');
      return;
    }
    for (const s of rows) {
      const stateTag = s.dirty ? `dirty:${String(s.stashSha || '').slice(0, 8)}` : `clean:${String(s.headSha || '').slice(0, 8)}`;
      console.log(`[${s.isoTime || fmtTime(s.ts)}] ${s.id} | ${stateTag} | ${s.repoRoot} | ${s.command || ''}`);
    }
    return;
  }

  if (cmd === 'rollback') {
    const targetId = positional[1] || 'latest';
    const res = rollbackToSnapshot(targetId, store, {
      dryRun: Boolean(flags['dry-run']),
      force: Boolean(flags.force),
      workspaceDir: typeof flags.workspace === 'string' ? flags.workspace : process.cwd(),
    });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(res.message);
      if (res.plannedSteps?.length) {
        console.log('Planned git steps:');
        for (const step of res.plannedSteps) console.log(`  $ ${step}`);
      }
    }
    if (!res.ok) process.exit(1);
    return;
  }

  if (cmd === 'explain') {
    const ctx = {
      conversationId: typeof flags.session === 'string' ? flags.session : '',
      workspacePath: typeof flags.workspace === 'string' ? flags.workspace : process.cwd(),
    };
    let res;
    let label = 'Command';
    let targetDisplay = '';

    if (typeof flags.file === 'string' && flags.file.trim()) {
      const actionRaw = String(flags.action || 'read').toLowerCase();
      const toolName =
        actionRaw === 'write' || actionRaw === 'write_file'
          ? 'write_file'
          : actionRaw === 'edit' || actionRaw === 'edit_file'
            ? 'edit_file'
            : 'read_file';
      targetDisplay = `${toolName} ${flags.file.trim()}`;
      label = 'File      ';
      res = explainToolCall({ name: toolName, args: { Path: flags.file.trim() } }, store, ctx);
    } else if (typeof flags.mcp === 'string' && flags.mcp.trim()) {
      const spec = flags.mcp.trim();
      const slash = spec.indexOf('/');
      const toolCall = slash > 0
        ? { name: 'call_mcp_tool', args: { ServerName: spec.slice(0, slash), ToolName: spec.slice(slash + 1), Arguments: {} } }
        : { name: spec.startsWith('mcp_') ? spec : `mcp_${spec}`, args: {} };
      targetDisplay = spec;
      label = 'MCP Tool  ';
      res = explainToolCall(toolCall, store, ctx);
    } else {
      const commandLine = positional.slice(1).join(' ').trim();
      if (!commandLine) {
        console.error('Usage: node src/cli.mjs explain "<command>" | --file "<path>" [--action read|write|edit] | --mcp "<server>/<tool>"');
        process.exit(1);
      }
      targetDisplay = commandLine;
      label = 'Command   ';
      res = flags.ai
        ? await explainCommandAsync(commandLine, store, { ...ctx, runSemantic: true })
        : explainCommand(commandLine, store, ctx);
    }

    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`${label}: ${targetDisplay}`);
    console.log(`Mode/Scope: ${res.mode} / ${res.scope} (filePolicy=${res.filePolicy}, mcpPolicy=${res.mcpPolicy})`);
    console.log(`Safe      : ${res.safe}${res.passThrough ? ' (in-workspace pass-through)' : ''}${res.blockedReason ? ` (${res.blockedReason})` : ''}`);
    console.log(`Explain   : ${res.explanation}`);
    console.log(`Decision  : ${res.predictedDecision}`);
    if (res.semanticReview) {
      const sr = res.semanticReview;
      if (sr.ok) {
        console.log(
          `AI Review : approve=${sr.approve}, risk=${sr.verdict?.risk}, conf=${sr.verdict?.confidence}, readonly=${sr.verdict?.readonly}, reversible=${sr.verdict?.reversible} (${sr.provider}/${sr.model}, ${sr.latencyMs}ms)`
        );
      } else {
        console.log(`AI Review : fallback (${sr.error}, ${sr.latencyMs || 0}ms)`);
      }
    }
    if (res.signatures.length > 0) {
      console.log('Signatures:');
      for (const s of res.signatures) {
        console.log(`  - ${s.signature} -> ${s.approved ? `APPROVED (${s.source}${s.rule ? ': ' + s.rule : ''})` : 'not yet approved'}`);
      }
    }
    return;
  }

  console.error(`Unknown subcommand: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(err?.message || err);
  process.exit(1);
});
