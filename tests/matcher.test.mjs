import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeToolCall, matchUserPattern } from '../src/matcher.mjs';

const cfg = (mode = 'balanced', extra = {}) => ({
  mode,
  neverAutoApprove: [],
  ...extra,
});

describe('matcher: run_command balanced mode', () => {
  it('groups git subcommands separately and handles -C vs -c', () => {
    const a = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git diff src/a.ts' } }, cfg());
    const b = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git -C C:\\repo diff src/b.ts --stat' } }, cfg());
    const c = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git log -n 5' } }, cfg());
    assert.equal(a.safe, true);
    assert.deepEqual(a.signatures, ['cmd:git:diff']);
    assert.deepEqual(b.signatures, ['cmd:git:diff']);
    assert.deepEqual(c.signatures, ['cmd:git:log']);

    // Dangerous git flags & subcommands are hard-blocked
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git -c core.pager=calc diff' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git push origin main' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git reset --hard HEAD~1' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git branch -D feat' } }, cfg()).safe, false);
  });

  it('separates npm run scripts and blocks npm publish/exec', () => {
    const t1 = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'npm run test -- a.spec.ts' } }, cfg());
    const t2 = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'npm run build' } }, cfg());
    assert.deepEqual(t1.signatures, ['cmd:npm:run:test']);
    assert.deepEqual(t2.signatures, ['cmd:npm:run:build']);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'npm publish' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'npm run deploy' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'npx cowsay hi' } }, cfg()).safe, false);
  });

  it('handles PowerShell cmdlets, aliases, transparent pipe filters, and blocks destructive verbs', () => {
    const ps1 = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'Get-Content a.txt | Select-Object -First 20 | Out-String' } }, cfg());
    const ps2 = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'gc b.txt | Where-Object Length -gt 5' } }, cfg());
    assert.equal(ps1.safe, true);
    assert.deepEqual(ps1.signatures, ['cmd:ps:get-content']);
    assert.deepEqual(ps2.signatures, ['cmd:ps:get-content']);

    // Dangerous pipe or destructive cmdlet blocked
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'Get-Content a.ps1 | iex' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'Remove-Item foo.txt -Force' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git status; del foo.txt' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'Get-ChildItem | ForEach-Object { Remove-Item $_ }' } }, cfg()).safe, false);
  });

  it('handles python/node scripts and blocks inline eval (-e/-c)', () => {
    assert.deepEqual(
      analyzeToolCall({ name: 'run_command', args: { CommandLine: 'python -m pytest tests/a.py' } }, cfg()).signatures,
      ['cmd:python:-m:pytest']
    );
    assert.deepEqual(
      analyzeToolCall({ name: 'run_command', args: { CommandLine: 'node --test tests/a.test.mjs' } }, cfg()).signatures,
      ['cmd:node:--test']
    );
    assert.deepEqual(
      analyzeToolCall({ name: 'run_command', args: { CommandLine: 'node scripts/check.mjs --env dev' } }, cfg()).signatures,
      ['cmd:node:script:scripts/check.mjs']
    );
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'node -e "process.exit(0)"' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'python -c "print(1)"' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'powershell -Command "Get-Date"' } }, cfg()).safe, false);
  });

  it('blocks mutating HTTP requests while allowing simple GET in balanced', () => {
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'curl https://example.com' } }, cfg()).safe, true);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'curl -X POST https://example.com -d "{}"' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'Invoke-RestMethod -Method Delete https://example.com/1' } }, cfg()).safe, false);
  });
});

describe('matcher: strict vs relaxed modes', () => {
  it('strict mode blocks write operations and local scripts while allowing readonly/tests', () => {
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git diff a.ts' } }, cfg('strict')).safe, true);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'pytest tests/a.py' } }, cfg('strict')).safe, true);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git commit -m "hi"' } }, cfg('strict')).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'npm install lodash' } }, cfg('strict')).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'node scripts/build.mjs' } }, cfg('strict')).safe, false);
  });

  it('relaxed mode merges safe subcommands under parent tool while still blocking high-risk ops', () => {
    assert.deepEqual(
      analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git diff a.ts' } }, cfg('relaxed')).signatures,
      ['cmd:git']
    );
    assert.deepEqual(
      analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git status' } }, cfg('relaxed')).signatures,
      ['cmd:git']
    );
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git push --force' } }, cfg('relaxed')).safe, false);
    assert.equal(analyzeToolCall({ name: 'run_command', args: { CommandLine: 'rm -rf dist' } }, cfg('relaxed')).safe, false);
  });
});

describe('matcher: files, mcp, and user patterns', () => {
  it('groups file reads by parent dir and blocks sensitive paths', () => {
    const f1 = analyzeToolCall({ name: 'read_file', args: { Path: 'D:\\docs\\notes\\a.md' } }, cfg());
    const f2 = analyzeToolCall({ name: 'read_file', args: { Path: 'D:\\docs\\notes\\b.md' } }, cfg());
    assert.equal(f1.safe, true);
    assert.deepEqual(f1.signatures, f2.signatures);

    assert.equal(analyzeToolCall({ name: 'read_file', args: { Path: 'C:\\Users\\me\\.ssh\\id_rsa' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'read_file', args: { Path: 'C:\\Users\\me\\.aws\\credentials' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'write_file', args: { Path: 'C:\\proj\\.env.local' } }, cfg()).safe, false);
    assert.equal(analyzeToolCall({ name: 'write_file', args: { Path: 'C:\\Users\\me\\.gemini\\config\\config.json' } }, cfg()).safe, false);
  });

  it('extracts MCP signatures for lazy, eager, compound-server, and resource tools', () => {
    const lazy = analyzeToolCall({ name: 'call_mcp_tool', args: { ServerName: 'github', ToolName: 'list_issues' } }, cfg());
    assert.deepEqual(lazy.signatures, ['mcp:github/list_issues']);
    const eager = analyzeToolCall({ name: 'mcp_github_list_issues', args: {} }, cfg());
    assert.deepEqual(eager.signatures, ['mcp:github/list_issues']);
    const compound = analyzeToolCall({ name: 'mcp_agy-fast_fast_batch_search', args: {} }, cfg());
    assert.deepEqual(compound.signatures, ['mcp:agy-fast_fast/batch_search']);
    const writeRelaxed = analyzeToolCall({ name: 'call_mcp_tool', args: { ServerName: 'github', ToolName: 'create_issue' } }, cfg('relaxed'));
    assert.deepEqual(writeRelaxed.signatures, ['mcp:github/*']);
    const resList = analyzeToolCall({ name: 'list_resources', args: { ServerName: 'notion' } }, cfg());
    assert.deepEqual(resList.signatures, ['mcp:notion/list_resources']);
  });

  it('supports exact, glob wildcard, and regex user rules', () => {
    assert.equal(matchUserPattern('cmd:git:diff', 'cmd:git:diff'), true);
    assert.equal(matchUserPattern('cmd:git:diff', 'cmd:git:*'), true);
    assert.equal(matchUserPattern('cmd:npm:run:test', 'regex:^cmd:npm:run:(test|lint)$'), true);
    assert.equal(matchUserPattern('cmd:npm:run:build', 'regex:^cmd:npm:run:(test|lint)$'), false);
  });
});
