import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createStore } from '../src/state_store.mjs';
import { explainToolCall, processHookPayload } from '../src/engine.mjs';
import { isSubtreeEligibleDir, parseEagerMcpName } from '../src/matcher.mjs';

function makeFilePre(id, name, filePath, extra = {}) {
  return {
    hookEventName: 'PreToolUse',
    conversationId: 'conv-fm-1',
    workspacePaths: ['E:\\Co-opProject\\Agy-smart-approve'],
    artifactDirectoryPath: 'C:\\Users\\demo\\.gemini\\antigravity\\brain\\conv-fm-1',
    cwd: 'E:\\Co-opProject\\Agy-smart-approve',
    toolCall: { id, name, args: { Path: filePath } },
    ...extra,
  };
}

function makeFilePost(pre, error = '') {
  return { ...pre, hookEventName: 'PostToolUse', error };
}

function makeMcpPre(id, name, args, extra = {}) {
  return {
    hookEventName: 'PreToolUse',
    conversationId: 'conv-fm-1',
    workspacePaths: ['E:\\Co-opProject\\Agy-smart-approve'],
    cwd: 'E:\\Co-opProject\\Agy-smart-approve',
    toolCall: { id, name, args },
    ...extra,
  };
}

function makeMcpPost(pre, error = '') {
  return { ...pre, hookEventName: 'PostToolUse', error };
}

describe('files policies: pass-through, subtree, auto_read, parent, readonly_only, guards', () => {
  let tmpDir;
  let store;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-smart-approve-fm-'));
    store = createStore(tmpDir);
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('passes through workspace files and artifact directory files with zero interference', () => {
    const wsRead = makeFilePre('ws-1', 'read_file', 'E:\\Co-opProject\\Agy-smart-approve\\src\\engine.mjs');
    const wsWrite = makeFilePre('ws-2', 'edit_file', 'E:\\Co-opProject\\Agy-smart-approve\\README.md');
    const artWrite = makeFilePre('art-1', 'write_file', 'C:\\Users\\demo\\.gemini\\antigravity\\brain\\conv-fm-1\\walkthrough.md');

    assert.deepEqual(processHookPayload(wsRead, store), { decision: 'allow' });
    assert.deepEqual(processHookPayload(wsWrite, store), { decision: 'allow' });
    assert.deepEqual(processHookPayload(artWrite, store), { decision: 'allow' });
    assert.equal(Object.keys(store.readState().pending).length, 0);
  });

  it('subtree policy (default): learns external dir and cascades to subdirectories while isolating read vs write', () => {
    const t0 = 1_700_000_000_000;
    const r1 = makeFilePre('f-r1', 'read_file', 'D:\\external-repo\\docs\\README.md');
    const res1 = processHookPayload(r1, store, t0);
    assert.equal(res1.decision, 'ask');
    assert.match(res1.reason, /首次确认/);
    processHookPayload(makeFilePost(r1), store, t0 + 100);

    // Nested subdirectory read inherits approval!
    const r2 = makeFilePre('f-r2', 'read_file', 'D:\\external-repo\\docs\\guides\\deep\\intro.md');
    const res2 = processHookPayload(r2, store, t0 + 200);
    assert.equal(res2.decision, 'auto_approve');
    assert.match(res2.reason, /上级目录/);

    // Write in the same directory MUST NOT inherit read approval
    const w1 = makeFilePre('f-w1', 'write_file', 'D:\\external-repo\\docs\\out.md');
    const resW1 = processHookPayload(w1, store, t0 + 300);
    assert.equal(resW1.decision, 'ask');
    processHookPayload(makeFilePost(w1), store, t0 + 400);

    // edit_file in a subdirectory inherits write approval
    const e1 = makeFilePre('f-e1', 'edit_file', 'D:\\external-repo\\docs\\guides\\edit.md');
    const resE1 = processHookPayload(e1, store, t0 + 500);
    assert.equal(resE1.decision, 'auto_approve');
  });

  it('blocks subtree cascading from drive root, system dirs, and user home directory', () => {
    assert.equal(isSubtreeEligibleDir('C:\\'), false);
    assert.equal(isSubtreeEligibleDir('C:\\Users'), false);
    assert.equal(isSubtreeEligibleDir('C:\\Users\\alice'), false);
    assert.equal(isSubtreeEligibleDir(os.homedir()), false);
    assert.equal(isSubtreeEligibleDir('D:\\external-repo\\docs'), true);

    // Approving a file directly in C:\Users\alice must NOT cascade to C:\Users\alice\Documents
    const t0 = 1_700_000_000_000;
    const homeFile = makeFilePre('h-1', 'read_file', 'C:\\Users\\alice\\notes.txt');
    processHookPayload(homeFile, store, t0);
    processHookPayload(makeFilePost(homeFile), store, t0 + 100);

    const subHomeFile = makeFilePre('h-2', 'read_file', 'C:\\Users\\alice\\Documents\\secret_plan.txt');
    assert.equal(processHookPayload(subHomeFile, store, t0 + 200).decision, 'ask');
  });

  it('auto_read policy: zero-click external read_file, approve-once external write, forceAsk still wins', () => {
    store.updateConfig((c) => ({ ...c, filePolicy: 'auto_read', forceAsk: ['file:read:d:/locked*'] }));

    const r1 = makeFilePre('ar-1', 'read_file', 'D:\\public-docs\\guide.md');
    const res1 = processHookPayload(r1, store);
    assert.equal(res1.decision, 'auto_approve');
    assert.match(res1.reason, /自动放行/);

    // forceAsk overrides auto_read
    const rLocked = makeFilePre('ar-2', 'read_file', 'D:\\locked\\private.md');
    assert.equal(processHookPayload(rLocked, store).decision, 'force_ask');

    // write_file still prompts once
    const w1 = makeFilePre('ar-3', 'write_file', 'D:\\public-docs\\out.md');
    assert.equal(processHookPayload(w1, store).decision, 'ask');
  });

  it('parent and readonly_only policies restrict directory depth and external writes', () => {
    const t0 = 1_700_000_000_000;
    store.updateConfig((c) => ({ ...c, filePolicy: 'parent' }));

    const r1 = makeFilePre('p-1', 'read_file', 'D:\\ext\\a\\one.txt');
    processHookPayload(r1, store, t0);
    processHookPayload(makeFilePost(r1), store, t0 + 50);

    // Sibling in exact same dir auto-approves, child dir does NOT
    assert.equal(processHookPayload(makeFilePre('p-2', 'read_file', 'D:\\ext\\a\\two.txt'), store, t0 + 100).decision, 'auto_approve');
    assert.equal(processHookPayload(makeFilePre('p-3', 'read_file', 'D:\\ext\\a\\sub\\three.txt'), store, t0 + 150).decision, 'ask');

    // readonly_only blocks external writes from learning
    store.updateConfig((c) => ({ ...c, filePolicy: 'readonly_only' }));
    const wBlocked = makeFilePre('ro-1', 'write_file', 'D:\\ext\\a\\out.txt');
    const resW = processHookPayload(wBlocked, store, t0 + 200);
    assert.equal(resW.decision, 'ask');
    assert.match(resW.reason, /高危拦截/);
    assert.match(resW.reason, /readonly_only/);
    assert.equal(Object.keys(store.readState().pending).length, 0);
  });

  it('hard-blocks sensitive credentials and system protected write paths with plain-text audit', () => {
    const sens1 = makeFilePre('s-1', 'read_file', 'C:\\Users\\alice\\.ssh\\id_ed25519');
    const sens2 = makeFilePre('s-2', 'read_file', 'D:\\other-proj\\certs\\prod.pem');
    const sysWrite = makeFilePre('s-3', 'write_file', 'C:\\Windows\\temp_hack.ini');
    const cfgWrite = makeFilePre('s-4', 'edit_file', 'C:\\Users\\alice\\.gemini\\config\\plugins\\foo\\a.js');

    for (const p of [sens1, sens2, sysWrite, cfgWrite]) {
      const r = processHookPayload(p, store);
      assert.equal(r.decision, 'ask');
      assert.match(r.reason, /🔴 高危拦截/);
    }
    const audits = store.readAudit(10);
    assert.equal(audits.length, 4);
    assert.ok(audits.every((a) => a.event === 'blocked_guard' && !/[🔴🟡🟢🔒]/.test(a.explanation)));
  });

  it('auto-approves built-in Antigravity skills/MCP schema reads while keeping config & writes protected', () => {
    const trustedReads = [
      makeFilePre('td-1', 'read_file', 'C:\\Users\\alice\\.gemini\\antigravity\\builtin\\skills\\agy-customizations\\SKILL.md'),
      makeFilePre('td-2', 'read_file', 'C:\\Users\\alice\\.gemini\\antigravity\\mcp\\bridge-protocol_bridge-protocol\\bridge_run.json'),
      makeFilePre('td-3', 'read_file', 'C:\\Users\\alice\\.agents\\skills\\dsh-plugin-suite\\SKILL.md'),
      makeFilePre('td-4', 'read_file', 'C:\\Users\\alice\\.gemini\\config\\plugins\\bridge-protocol\\skills\\bridge-protocol\\SKILL.md'),
    ];
    for (const p of trustedReads) {
      assert.equal(processHookPayload(p, store).decision, 'auto_approve', `expected auto_approve for ${p.toolCall.args.Path}`);
    }

    // Real agent mcp_config.json stays sensitive-blocked, whereas a repo's template mcp_config.json is normal external read
    const agentMcpCfg = makeFilePre('td-5', 'read_file', 'C:\\Users\\alice\\.gemini\\config\\mcp_config.json');
    const agentMcpRes = processHookPayload(agentMcpCfg, store);
    assert.equal(agentMcpRes.decision, 'ask');
    assert.match(agentMcpRes.reason, /🔴 高危拦截/);

    const repoMcpCfg = makeFilePre('td-6', 'read_file', 'D:\\other-repo\\antigravity-plugin\\mcp_config.json');
    const repoMcpRes = processHookPayload(repoMcpCfg, store);
    assert.equal(repoMcpRes.decision, 'ask');
    assert.match(repoMcpRes.reason, /🟡 首次确认/);
  });
});

describe('MCP policies: compound parser, 3-tier classification, deep run_checks & apply_edits inspection', () => {
  let tmpDir;
  let store;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-smart-approve-mcp-'));
    store = createStore(tmpDir);
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('parses eager MCP tool names accurately including compound server names', () => {
    assert.deepEqual(parseEagerMcpName('mcp_agy-fast_fast_batch_search'), {
      server: 'agy-fast_fast',
      tool: 'batch_search',
    });
    assert.deepEqual(parseEagerMcpName('mcp_agy-fast_fast_run_checks'), {
      server: 'agy-fast_fast',
      tool: 'run_checks',
    });
    assert.deepEqual(parseEagerMcpName('mcp_magpie-artifacts_publish_artifact'), {
      server: 'magpie-artifacts',
      tool: 'publish_artifact',
    });
    assert.deepEqual(parseEagerMcpName('mcp_github_list_issues'), {
      server: 'github',
      tool: 'list_issues',
    });
  });

  it('tiered policy (default): zero-click read-only MCP, approve-once write MCP, hard-blocked high-risk MCP', () => {
    const t0 = 1_700_000_000_000;

    // Tier 1: read-only MCP tools auto-approve immediately in auto mode
    const ro1 = makeMcpPre('m-1', 'mcp_agy-fast_fast_batch_search', { queries: [{ type: 'text', pattern: 'foo' }] });
    const ro2 = makeMcpPre('m-2', 'call_mcp_tool', { ServerName: 'github', ToolName: 'list_shared_drives', Arguments: {} });
    const ro3 = makeMcpPre('m-3', 'call_mcp_tool', { ServerName: 'vercel', ToolName: 'get_deploy_status', Arguments: {} });
    const ro4 = makeMcpPre('m-4', 'list_resources', { ServerName: 'notion' });
    const ro5 = makeMcpPre('m-5', 'call_mcp_tool', { ServerName: 'bridge-protocol_bridge-protocol', ToolName: 'bridge_doctor', Arguments: {} });
    const ro6 = makeMcpPre('m-6', 'call_mcp_tool', { ServerName: 'bridge-protocol_bridge-protocol', ToolName: 'bridge_models', Arguments: {} });
    const ro7 = makeMcpPre('m-7', 'call_mcp_tool', { ServerName: 'bridge-protocol_bridge-protocol', ToolName: 'bridge_sessions', Arguments: {} });
    for (const p of [ro1, ro2, ro3, ro4, ro5, ro6, ro7]) {
      const r = processHookPayload(p, store, t0);
      assert.equal(r.decision, 'auto_approve', `expected auto_approve for ${p.toolCall.name}`);
    }

    // Tier 2: reversible write MCP prompts once per server/tool, then auto-approves
    const w1 = makeMcpPre('m-w1', 'mcp_magpie-artifacts_publish_artifact', { title: 'Demo' });
    const resW1 = processHookPayload(w1, store, t0 + 100);
    assert.equal(resW1.decision, 'ask');
    assert.match(resW1.reason, /🟡 首次确认/);
    processHookPayload(makeMcpPost(w1), store, t0 + 200);

    const w2 = makeMcpPre('m-w2', 'mcp_magpie-artifacts_publish_artifact', { title: 'Demo 2' });
    assert.equal(processHookPayload(w2, store, t0 + 300).decision, 'auto_approve');

    // Tier 3: destructive / external side-effect MCP tools are hard-blocked and never learned
    const highRiskCalls = [
      makeMcpPre('m-hr1', 'call_mcp_tool', { ServerName: 'magpie-artifacts', ToolName: 'delete_artifact', Arguments: {} }),
      makeMcpPre('m-hr2', 'call_mcp_tool', { ServerName: 'magpie-artifacts', ToolName: 'share_artifact', Arguments: {} }),
      makeMcpPre('m-hr3', 'call_mcp_tool', { ServerName: 'gmail', ToolName: 'send_email', Arguments: {} }),
      makeMcpPre('m-hr4', 'call_mcp_tool', { ServerName: 'stripe', ToolName: 'charge_customer', Arguments: {} }),
      makeMcpPre('m-hr5', 'call_mcp_tool', { ServerName: 'agy-beautify_agy-dsh-subagent', ToolName: 'dsh_run', Arguments: {} }),
    ];
    for (const p of highRiskCalls) {
      const r = processHookPayload(p, store, t0 + 400);
      assert.equal(r.decision, 'ask');
      assert.match(r.reason, /🔴 高危拦截/);
    }
    assert.equal(Object.keys(store.readState().pending).length, 0);
  });

  it('deeply inspects agy-fast run_checks inner commands and apply_edits targets/verify', () => {
    // 1. run_checks with strictly read-only/test commands -> auto_approve
    const safeChecks = makeMcpPre('rc-1', 'mcp_agy-fast_fast_run_checks', {
      commands: [{ command: 'node --test tests/matcher.test.mjs' }, { command: 'git status --short' }],
    });
    assert.equal(processHookPayload(safeChecks, store).decision, 'auto_approve');

    // 2. run_checks with a destructive command inside -> hard-blocked with translated Chinese reason
    const badChecks = makeMcpPre('rc-2', 'mcp_agy-fast_fast_run_checks', {
      commands: [{ command: 'git status' }, { command: 'Remove-Item -Recurse -Force dist' }],
    });
    const resBad = processHookPayload(badChecks, store);
    assert.equal(resBad.decision, 'ask');
    assert.match(resBad.reason, /🔴 高危拦截/);
    assert.match(resBad.reason, /run_checks/);

    // 3. apply_edits targeting sensitive file -> hard-blocked
    const badEditPath = makeMcpPre('ae-1', 'mcp_agy-fast_fast_apply_edits', {
      cwd: 'C:\\Users\\alice',
      edits: [{ path: '.ssh/config', hunks: [] }],
    });
    const resEditPath = processHookPayload(badEditPath, store);
    assert.equal(resEditPath.decision, 'ask');
    assert.match(resEditPath.reason, /敏感凭据/);

    // 4. apply_edits with dangerous verify command -> hard-blocked
    const badVerify = makeMcpPre('ae-2', 'mcp_agy-fast_fast_apply_edits', {
      cwd: 'E:\\Co-opProject\\Agy-smart-approve',
      edits: [{ path: 'README.md', hunks: [] }],
      verify: 'git push --force origin main',
    });
    const resVerify = processHookPayload(badVerify, store);
    assert.equal(resVerify.decision, 'ask');
    assert.match(resVerify.reason, /verify/);
  });

  it('supports conservative and server MCP policies and explainToolCall diagnostics', () => {
    const t0 = 1_700_000_000_000;

    // conservative: even read-only MCP asks once before learning
    store.updateConfig((c) => ({ ...c, mcpPolicy: 'conservative' }));
    const ro = makeMcpPre('c-1', 'call_mcp_tool', { ServerName: 'github', ToolName: 'list_issues', Arguments: {} });
    assert.equal(processHookPayload(ro, store, t0).decision, 'ask');
    processHookPayload(makeMcpPost(ro), store, t0 + 50);
    assert.equal(processHookPayload(ro, store, t0 + 100).decision, 'auto_approve');

    // server: approving one normal write tool on github merges other normal write tools on github, NOT high-risk
    store.updateConfig((c) => ({ ...c, mcpPolicy: 'server' }));
    const w1 = makeMcpPre('sv-1', 'call_mcp_tool', { ServerName: 'github', ToolName: 'create_issue', Arguments: {} });
    assert.equal(processHookPayload(w1, store, t0 + 200).decision, 'ask');
    processHookPayload(makeMcpPost(w1), store, t0 + 250);

    const w2 = makeMcpPre('sv-2', 'call_mcp_tool', { ServerName: 'github', ToolName: 'update_issue', Arguments: {} });
    assert.equal(processHookPayload(w2, store, t0 + 300).decision, 'auto_approve');

    const hr = makeMcpPre('sv-3', 'call_mcp_tool', { ServerName: 'github', ToolName: 'delete_repo', Arguments: {} });
    const hrRes = processHookPayload(hr, store, t0 + 350);
    assert.equal(hrRes.decision, 'ask');
    assert.match(hrRes.reason, /🔴 高危拦截/);

    // explainToolCall reports in-workspace pass-through accurately
    const expWs = explainToolCall(
      { name: 'read_file', args: { Path: 'E:\\Co-opProject\\Agy-smart-approve\\src\\cli.mjs' } },
      store,
      { workspacePath: 'E:\\Co-opProject\\Agy-smart-approve' }
    );
    assert.equal(expWs.passThrough, true);
    assert.match(expWs.predictedDecision, /pass-through/);
  });
});
