import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createStore } from '../src/state_store.mjs';
import { explainCommand, processHookPayload } from '../src/engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const HOOK_SCRIPT = path.resolve(__dirname, '..', 'hooks', 'approval_hook.mjs');

function makePre(id, cmd, extra = {}) {
  return {
    hookEventName: 'PreToolUse',
    conversationId: 'conv-1',
    workspacePaths: ['C:\\proj\\demo'],
    cwd: 'C:\\proj\\demo',
    toolCall: {
      id,
      name: 'run_command',
      args: { CommandLine: cmd },
    },
    ...extra,
  };
}

function makePost(id, cmd, error = '', extra = {}) {
  return {
    hookEventName: 'PostToolUse',
    conversationId: 'conv-1',
    workspacePaths: ['C:\\proj\\demo'],
    cwd: 'C:\\proj\\demo',
    error,
    toolCall: {
      id,
      name: 'run_command',
      args: { CommandLine: cmd },
    },
    ...extra,
  };
}

describe('engine: end-to-end PreToolUse + PostToolUse learning', () => {
  let tmpDir;
  let store;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-smart-approve-test-'));
    store = createStore(tmpDir);
    // Test learn-after-1st-click semantics explicitly in balanced + session mode
    store.updateConfig((c) => ({ ...c, mode: 'balanced', scope: 'session' }));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('learns after first approved command and auto-approves similar command in same session', () => {
    const t0 = 1_700_000_000_000;

    // 1st call: prompts once with Chinese explanation
    const r1 = processHookPayload(makePre('tc-1', 'git diff src/a.ts'), store, t0);
    assert.equal(r1.decision, 'ask');
    assert.match(r1.reason, /首次确认/);

    // User approves -> PostToolUse fires
    const p1 = processHookPayload(makePost('tc-1', 'git diff src/a.ts', ''), store, t0 + 500);
    assert.deepEqual(p1, {});

    // 2nd similar call: auto-approved!
    const r2 = processHookPayload(makePre('tc-2', 'git diff src/b.ts --stat'), store, t0 + 1000);
    assert.equal(r2.decision, 'auto_approve');
    assert.match(r2.reason, /相似放行/);
    assert.match(r2.reason, /git diff/);

    // Different subcommand still asks
    const r3 = processHookPayload(makePre('tc-3', 'git log -n 5'), store, t0 + 1500);
    assert.equal(r3.decision, 'ask');

    // Different session does not inherit session-scoped approval
    const r4 = processHookPayload(makePre('tc-4', 'git diff src/c.ts', { conversationId: 'conv-2' }), store, t0 + 2000);
    assert.equal(r4.decision, 'ask');
  });

  it('learns even if an approved command exits non-zero (e.g. failing test), but NEVER on rejection', () => {
    const t0 = 1_700_000_000_000;

    // Rejected command must NOT be learned
    processHookPayload(makePre('tc-rej', 'pytest tests/a.py'), store, t0);
    processHookPayload(makePost('tc-rej', 'pytest tests/a.py', 'User rejected tool call'), store, t0 + 100);
    const afterReject = processHookPayload(makePre('tc-rej-2', 'pytest tests/b.py'), store, t0 + 200);
    assert.equal(afterReject.decision, 'ask');

    // Approved command that fails with exit status 1 SHOULD be learned
    processHookPayload(makePost('tc-rej-2', 'pytest tests/b.py', 'exit status 1'), store, t0 + 300);
    const afterRun = processHookPayload(makePre('tc-rej-3', 'pytest tests/c.py'), store, t0 + 400);
    assert.equal(afterRun.decision, 'auto_approve');
  });

  it('requires EVERY segment in a compound command to be approved and safe', () => {
    const t0 = 1_700_000_000_000;

    // Approve git status only
    processHookPayload(makePre('tc-1', 'git status'), store, t0);
    processHookPayload(makePost('tc-1', 'git status', ''), store, t0 + 100);

    // Compound with unapproved git diff -> NOT auto-approved
    const r1 = processHookPayload(makePre('tc-2', 'git status; git diff a.ts'), store, t0 + 200);
    assert.equal(r1.decision, 'ask');

    // Compound with dangerous Remove-Item -> NEVER auto-approved
    const rDanger = processHookPayload(makePre('tc-3', 'git status; Remove-Item foo.txt'), store, t0 + 300);
    assert.equal(rDanger.decision, 'ask');

    // Once user approves `git status; git diff a.ts`, BOTH signatures are learned
    processHookPayload(makePost('tc-2', 'git status; git diff a.ts', ''), store, t0 + 400);
    const r2 = processHookPayload(makePre('tc-4', 'git status; git diff b.ts'), store, t0 + 500);
    assert.equal(r2.decision, 'auto_approve');
  });

  it('respects workspace scope sliding TTL renewal and idle expiration', () => {
    store.updateConfig((c) => {
      c.scope = 'workspace';
      c.workspaceTtlMinutes = 10;
      return c;
    });
    const t0 = 1_700_000_000_000;

    processHookPayload(makePre('tc-1', 'git status', { conversationId: 'conv-A' }), store, t0);
    processHookPayload(makePost('tc-1', 'git status', '', { conversationId: 'conv-A' }), store, t0 + 100);

    // Different conversation in SAME workspace within TTL -> auto_approve (slides expiresAt to t0 + 15m)
    const rWithin = processHookPayload(
      makePre('tc-2', 'git status -s', { conversationId: 'conv-B' }),
      store,
      t0 + 5 * 60 * 1000
    );
    assert.equal(rWithin.decision, 'auto_approve');

    // Active use at t0 + 11m stays approved (slides expiresAt to t0 + 21m)
    const rSlid = processHookPayload(
      makePre('tc-3', 'git status -s', { conversationId: 'conv-B' }),
      store,
      t0 + 11 * 60 * 1000
    );
    assert.equal(rSlid.decision, 'auto_approve');

    // After 10m of inactivity (t0 + 22m > t0 + 21m) -> expires back to ask
    const rExpired = processHookPayload(
      makePre('tc-4', 'git status -s', { conversationId: 'conv-B' }),
      store,
      t0 + 22 * 60 * 1000
    );
    assert.equal(rExpired.decision, 'ask');
  });

  it('enforces forceAsk over persistentAllow and supports pause/resume', () => {
    store.updateConfig((c) => {
      c.persistentAllow = ['cmd:git:*'];
      c.forceAsk = ['cmd:git:commit'];
      return c;
    });

    assert.equal(processHookPayload(makePre('tc-1', 'git diff a.ts'), store).decision, 'auto_approve');
    assert.equal(processHookPayload(makePre('tc-2', 'git commit -m "x"'), store).decision, 'force_ask');

    // Pause disables auto_approve
    store.updateConfig((c) => ({ ...c, enabled: false }));
    assert.equal(processHookPayload(makePre('tc-3', 'git diff a.ts'), store).decision, 'allow');
  });

  it('respects tools.files toggle and merges external files when enabled', () => {
    const filePre = {
      hookEventName: 'PreToolUse',
      conversationId: 'conv-1',
      workspacePaths: ['C:\\proj\\demo'],
      toolCall: { id: 'f-1', name: 'read_file', args: { Path: 'D:\\ext\\docs\\a.txt' } },
    };
    // Explicitly disabled -> pass-through, does not learn
    store.updateConfig((c) => ({ ...c, tools: { ...c.tools, files: false } }));
    assert.equal(processHookPayload(filePre, store).decision, 'allow');
    assert.equal(Object.keys(store.readState().pending).length, 0);

    // Re-enable files -> prompts once, learns, then auto-approves sibling & nested file
    store.updateConfig((c) => ({ ...c, tools: { ...c.tools, files: true } }));
    assert.equal(processHookPayload(filePre, store).decision, 'ask');
    processHookPayload({ ...filePre, hookEventName: 'PostToolUse', error: '' }, store);
    const filePre2 = {
      ...filePre,
      toolCall: { id: 'f-2', name: 'read_file', args: { Path: 'D:\\ext\\docs\\b.txt' } },
    };
    assert.equal(processHookPayload(filePre2, store).decision, 'auto_approve');
  });

  it('explainCommand reports accurate diagnostics', () => {
    const exp = explainCommand('git status; Remove-Item foo', store);
    assert.equal(exp.safe, false);
    assert.match(exp.blockedReason, /blocked_command:remove-item/);
  });

  it('hook subprocess handles valid and malformed stdin gracefully', () => {
    const env = { ...process.env, AGY_SMART_APPROVE_DATA_DIR: tmpDir };
    const outMalformed = execFileSync(process.execPath, [HOOK_SCRIPT], {
      input: '{not valid json',
      encoding: 'utf8',
      env,
    }).trim();
    assert.equal(outMalformed, '{}');

    const outPre = execFileSync(process.execPath, [HOOK_SCRIPT], {
      input: JSON.stringify(makePre('sub-1', 'git status')),
      encoding: 'utf8',
      env,
    }).trim();
    const parsedPre = JSON.parse(outPre);
    assert.equal(parsedPre.decision, 'ask');
    assert.match(parsedPre.reason, /首次确认/);
  });

  it('hooks.json command works via shell from an arbitrary working directory', () => {
    const hooksJson = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '..', 'hooks.json'), 'utf8')
    );
    const cmdStr = hooksJson['agy-smart-approve'].PreToolUse[0].hooks[0].command;
    const env = { ...process.env, AGY_SMART_APPROVE_DATA_DIR: tmpDir };

    // Run from os.tmpdir() (NOT plugin root) to verify cwd-independence
    const out1 = execFileSync(cmdStr, {
      shell: true,
      cwd: os.tmpdir(),
      input: JSON.stringify(makePre('cwd-1', 'Get-Date')),
      encoding: 'utf8',
      env,
    }).trim();
    assert.equal(JSON.parse(out1).decision, 'ask');

    const outPost = execFileSync(cmdStr, {
      shell: true,
      cwd: os.tmpdir(),
      input: JSON.stringify(makePost('cwd-1', 'Get-Date', '')),
      encoding: 'utf8',
      env,
    }).trim();
    assert.deepEqual(JSON.parse(outPost), {});

    const out2 = execFileSync(cmdStr, {
      shell: true,
      cwd: os.tmpdir(),
      input: JSON.stringify(makePre('cwd-2', 'Get-Date -Format yyyy-MM-dd')),
      encoding: 'utf8',
      env,
    }).trim();
    const parsed2 = JSON.parse(out2);
    assert.equal(parsed2.decision, 'auto_approve');
    assert.match(parsed2.reason, /相似放行/);
  });
});
