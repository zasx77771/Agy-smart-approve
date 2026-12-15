import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import { createStore } from '../src/state_store.mjs';
import {
  handlePreToolUseAsync,
  processHookPayloadAsync,
  explainCommandAsync,
} from '../src/engine.mjs';
import {
  parseSemanticJson,
  evaluateSemanticDecision,
  reviewCommandSemantics,
} from '../src/semantic_reviewer.mjs';
import {
  createWorkspaceSnapshot,
  listSnapshots,
  rollbackToSnapshot,
} from '../src/git_snapshot.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeTempStore() {
  const dir = makeTempDir('agy-smart-sem-');
  return { dir, store: createStore(dir) };
}

function makeTempGitRepo() {
  const dir = makeTempDir('agy-smart-git-');
  const git = (args) =>
    execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }).trim();
  git(['init']);
  git(['config', 'core.autocrlf', 'false']);
  git(['config', 'user.email', 'test@example.com']);
  git(['config', 'user.name', 'Test User']);
  fs.writeFileSync(path.join(dir, 'app.txt'), 'line1\n', 'utf8');
  git(['add', 'app.txt']);
  git(['commit', '-m', 'init']);
  return { dir, git };
}

function makeMockFetch(responder) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init, body: init?.body ? JSON.parse(init.body) : null });
    return responder(url, init, calls.length);
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}

test('semantic_reviewer: JSON extraction and conservative verdict policy', () => {
  const fenced = 'Sure:\n```json\n{"safe":true,"readonly":true,"reversible":true,"workspaceOnly":true,"confidence":0.92,"risk":"none","reasonZh":"只读列出构建配置"}\n```';
  const parsed = parseSemanticJson(fenced);
  assert.equal(parsed.safe, true);
  assert.equal(parsed.readonly, true);

  // grey_syntax requires strict readonly + workspaceOnly + risk=none + conf>=0.85
  assert.equal(
    evaluateSemanticDecision(
      { safe: true, readonly: true, reversible: true, workspaceOnly: true, confidence: 0.9, risk: 'none', reasonZh: '只读检查' },
      { zone: 'grey_syntax', allowWriteAutoApprove: true }
    ).approve,
    true
  );
  assert.equal(
    evaluateSemanticDecision(
      { safe: true, readonly: false, reversible: true, workspaceOnly: true, confidence: 0.99, risk: 'none', reasonZh: '写文件' },
      { zone: 'grey_syntax', allowWriteAutoApprove: true }
    ).approve,
    false
  );

  // unlearned_safe reversible write respects allowWriteAutoApprove flag
  const revVerdict = { safe: true, readonly: false, reversible: true, workspaceOnly: true, confidence: 0.9, risk: 'low', reasonZh: '本地编译构建' };
  assert.equal(evaluateSemanticDecision(revVerdict, { zone: 'unlearned_safe', allowWriteAutoApprove: false }).approve, false);
  const revOk = evaluateSemanticDecision(revVerdict, { zone: 'unlearned_safe', allowWriteAutoApprove: true });
  assert.equal(revOk.approve, true);
  assert.equal(revOk.kind, 'semantic_reversible');
});

test('engine async: hard-blocked commands and fast-path hits NEVER invoke semantic reviewer', async () => {
  const { dir, store } = makeTempStore();
  try {
    store.updateConfig((c) => {
      c.mode = 'auto';
      c.semanticReview.enabled = true;
      c.forceAsk = ['cmd:cargo:build'];
      return c;
    });

    const mockFetch = makeMockFetch(async () => {
      throw new Error('fetch should never be called');
    });

    // 1. Hard-blocked destructive command (rm -rf) -> 0 AI calls
    const r1 = await handlePreToolUseAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c1',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't1', name: 'run_command', args: { CommandLine: 'rm -rf dist' } },
      },
      store,
      { fetchImpl: mockFetch }
    );
    assert.equal(r1.decision, 'ask');
    assert.match(r1.reason, /高危拦截/);
    assert.equal(mockFetch.calls.length, 0);

    // 2. Hard-blocked git push -> 0 AI calls
    const r2 = await handlePreToolUseAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c1',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't2', name: 'run_command', args: { CommandLine: 'git push origin main' } },
      },
      store,
      { fetchImpl: mockFetch }
    );
    assert.equal(r2.decision, 'ask');
    assert.equal(mockFetch.calls.length, 0);

    // 3. Static read-only fast path (git status) -> 0 AI calls
    const r3 = await handlePreToolUseAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c1',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't3', name: 'run_command', args: { CommandLine: 'git status' } },
      },
      store,
      { fetchImpl: mockFetch }
    );
    assert.equal(r3.decision, 'auto_approve');
    assert.equal(mockFetch.calls.length, 0);

    // 4. forceAsk rule -> 0 AI calls
    const r4 = await handlePreToolUseAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c1',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't4', name: 'run_command', args: { CommandLine: 'cargo build' } },
      },
      store,
      { fetchImpl: mockFetch }
    );
    assert.equal(r4.decision, 'force_ask');
    assert.equal(mockFetch.calls.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('engine async: Ollama & OpenAI semantic review approves safe grey commands and enriches prompts on caution', async () => {
  const { dir, store } = makeTempStore();
  try {
    // 1. Ollama provider on unlearned safe command
    store.updateConfig((c) => {
      c.mode = 'auto';
      c.semanticReview.enabled = true;
      c.semanticReview.provider = 'ollama';
      c.semanticReview.baseUrl = 'http://127.0.0.1:11434';
      c.semanticReview.model = 'qwen2.5-coder:3b';
      c.semanticReview.allowWriteAutoApprove = true;
      return c;
    });

    const ollamaFetch = makeMockFetch(async (url) => {
      assert.equal(url, 'http://127.0.0.1:11434/api/chat');
      return {
        ok: true,
        status: 200,
        json: async () => ({
          message: {
            content: JSON.stringify({
              safe: true,
              readonly: false,
              reversible: true,
              workspaceOnly: true,
              confidence: 0.91,
              risk: 'low',
              reasonZh: '本地编译 Rust 工作区代码',
            }),
          },
        }),
      };
    });

    const r1 = await processHookPayloadAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c2',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't10', name: 'run_command', args: { CommandLine: 'cargo build' } },
      },
      store,
      { fetchImpl: ollamaFetch }
    );
    assert.equal(r1.decision, 'auto_approve');
    assert.match(r1.reason, /语义放行/);
    assert.match(r1.reason, /本地编译 Rust/);
    assert.equal(ollamaFetch.calls.length, 1);
    assert.equal(ollamaFetch.calls[0].body.keep_alive, '30m');

    // 2. OpenAI-compatible provider on grey_syntax (PowerShell variable assignment)
    store.updateConfig((c) => {
      c.semanticReview.provider = 'openai';
      c.semanticReview.baseUrl = 'https://api.example.com/v1';
      c.semanticReview.model = 'deepseek-chat';
      c.semanticReview.apiKey = 'sk-test-secret';
      return c;
    });

    const openaiReadonlyFetch = makeMockFetch(async (url, init) => {
      assert.equal(url, 'https://api.example.com/v1/chat/completions');
      assert.equal(init.headers.Authorization, 'Bearer sk-test-secret');
      return {
        ok: true,
        status: 200,
        json: async () => ({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  safe: true,
                  readonly: true,
                  reversible: true,
                  workspaceOnly: true,
                  confidence: 0.95,
                  risk: 'none',
                  reasonZh: '仅统计工作区行数',
                }),
              },
            },
          ],
        }),
      };
    });

    const r2 = await processHookPayloadAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c2',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: {
          id: 't11',
          name: 'run_command',
          args: { CommandLine: '$fw = [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription; Write-Output $fw' },
        },
      },
      store,
      { fetchImpl: openaiReadonlyFetch }
    );
    assert.equal(r2.decision, 'auto_approve');
    assert.match(r2.reason, /语义放行/);

    // 3. Model flags caution -> falls back to ask with Chinese semantic hint
    const cautionFetch = makeMockFetch(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        choices: [
          {
            message: {
              content: JSON.stringify({
                safe: false,
                readonly: false,
                reversible: false,
                workspaceOnly: false,
                confidence: 0.9,
                risk: 'high',
                reasonZh: '可能修改外部构建缓存',
              }),
            },
          },
        ],
      }),
    }));

    const r3 = await processHookPayloadAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c2',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't12', name: 'run_command', args: { CommandLine: 'npm install left-pad' } },
      },
      store,
      { fetchImpl: cautionFetch }
    );
    assert.equal(r3.decision, 'ask');
    assert.match(r3.reason, /语义提示：可能修改外部构建缓存/);

    // 4. explainCommandAsync tests live semantic review without mutating state
    const exp = await explainCommandAsync(
      'cargo build',
      store,
      { workspacePath: dir, runSemantic: true, fetchImpl: cautionFetch }
    );
    assert.equal(exp.greyZone, 'unlearned_safe');
    assert.equal(exp.semanticReview?.ok, true);
    assert.equal(exp.semanticReview?.approve, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('semantic_reviewer: timeout, HTTP error, and malformed JSON fail safe cleanly', async () => {
  const { dir, store } = makeTempStore();
  try {
    store.updateConfig((c) => {
      c.mode = 'auto';
      c.semanticReview.enabled = true;
      c.semanticReview.timeoutMs = 500;
      return c;
    });

    // Timeout simulation
    const slowFetch = async (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () => {
          const e = new Error('The operation was aborted');
          e.name = 'AbortError';
          reject(e);
        });
      });

    const timeoutRes = await reviewCommandSemantics(
      { commandLine: 'cargo build', zone: 'unlearned_safe' },
      { provider: 'ollama', timeoutMs: 500 },
      { fetchImpl: slowFetch }
    );
    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.approve, false);
    assert.equal(timeoutRes.error, 'timeout');

    // HTTP 500 -> engine falls back to normal first_confirm ask
    const errFetch = makeMockFetch(async () => ({ ok: false, status: 500 }));
    const rErr = await handlePreToolUseAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c3',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't20', name: 'run_command', args: { CommandLine: 'cargo build' } },
      },
      store,
      { fetchImpl: errFetch }
    );
    assert.equal(rErr.decision, 'ask');
    assert.match(rErr.reason, /首次确认/);

    // Invalid JSON content -> fail safe
    const badJsonFetch = makeMockFetch(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ message: { content: 'not json at all' } }),
    }));
    const rBad = await handlePreToolUseAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c3',
        cwd: dir,
        workspacePaths: [dir],
        toolCall: { id: 't21', name: 'run_command', args: { CommandLine: 'cargo build' } },
      },
      store,
      { fetchImpl: badJsonFetch }
    );
    assert.equal(rBad.decision, 'ask');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('git_snapshot: non-invasive detached snapshot, dry-run, rollback, and head_moved guard', async () => {
  const { dir: storeDir, store } = makeTempStore();
  const { dir: repoDir, git } = makeTempGitRepo();
  try {
    // Modify tracked file (dirty working tree)
    fs.writeFileSync(path.join(repoDir, 'app.txt'), 'line1\nimportant-wip\n', 'utf8');

    store.updateConfig((c) => {
      c.mode = 'auto';
      c.snapshot.enabled = true;
      c.semanticReview.enabled = true;
      c.semanticReview.allowWriteAutoApprove = true;
      return c;
    });

    const okFetch = makeMockFetch(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        message: {
          content: JSON.stringify({
            safe: true,
            readonly: false,
            reversible: true,
            workspaceOnly: true,
            confidence: 0.92,
            risk: 'low',
            reasonZh: '本地格式化代码',
          }),
        },
      }),
    }));

    const decision = await handlePreToolUseAsync(
      {
        hookEventName: 'PreToolUse',
        conversationId: 'c4',
        cwd: repoDir,
        workspacePaths: [repoDir],
        toolCall: { id: 't30', name: 'run_command', args: { CommandLine: 'npm run build' } },
      },
      store,
      { fetchImpl: okFetch }
    );
    assert.equal(decision.decision, 'auto_approve');
    assert.match(decision.reason, /已建快照/);

    // Must NOT pollute `git stash list`!
    assert.equal(git(['stash', 'list']), '');

    const snaps = listSnapshots(store, { repoRoot: repoDir });
    assert.equal(snaps.length, 1);
    assert.equal(snaps[0].dirty, true);
    assert.ok(snaps[0].stashSha);

    // Simulate an accidental destructive edit to the tracked file
    fs.writeFileSync(path.join(repoDir, 'app.txt'), 'CORRUPTED\n', 'utf8');

    // Dry-run must not mutate working tree
    const dry = rollbackToSnapshot(snaps[0].id, store, { dryRun: true });
    assert.equal(dry.ok, true);
    assert.equal(dry.dryRun, true);
    assert.equal(fs.readFileSync(path.join(repoDir, 'app.txt'), 'utf8'), 'CORRUPTED\n');

    // Real rollback restores original dirty WIP content + creates a pre-rollback backup snapshot
    const rb = rollbackToSnapshot(snaps[0].id, store);
    assert.equal(rb.ok, true);
    assert.ok(rb.backup?.id);
    assert.equal(fs.readFileSync(path.join(repoDir, 'app.txt'), 'utf8'), 'line1\nimportant-wip\n');

    // Head-moved guard: make a new commit, then attempt rollback to earlier snapshot without --force
    fs.writeFileSync(path.join(repoDir, 'app.txt'), 'committed-change\n', 'utf8');
    git(['add', 'app.txt']);
    git(['commit', '-m', 'second']);

    const blockedRb = rollbackToSnapshot(snaps[0].id, store, { force: false });
    assert.equal(blockedRb.ok, false);
    assert.equal(blockedRb.error, 'head_moved');

    // With force: true it restores cleanly
    const forcedRb = rollbackToSnapshot(snaps[0].id, store, { force: true });
    assert.equal(forcedRb.ok, true);
    assert.equal(fs.readFileSync(path.join(repoDir, 'app.txt'), 'utf8'), 'line1\nimportant-wip\n');

    // Standalone createWorkspaceSnapshot on clean repo records clean HEAD
    git(['checkout', '--', 'app.txt']);
    const cleanSnap = createWorkspaceSnapshot(repoDir, { command: 'npm run build' }, store);
    assert.ok(cleanSnap);
    assert.equal(cleanSnap.dirty, false);
    assert.equal(cleanSnap.stashSha, null);
  } finally {
    fs.rmSync(storeDir, { recursive: true, force: true });
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});
