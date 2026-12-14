import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  analyzeLocalScriptFile,
  analyzeNodeCode,
  analyzePowerShellScript,
  analyzePythonCode,
  stripPowerShellComments,
} from '../src/script_analyzer.mjs';
import { analyzeToolCall } from '../src/matcher.mjs';
import { createStore } from '../src/state_store.mjs';
import { processHookPayload } from '../src/engine.mjs';

describe('script_analyzer: PowerShell static read-only checks', () => {
  it('strips # comments including apostrophes without breaking quotes', () => {
    const s = "# Update workspace's vars\nWrite-Output 'hello # not comment'";
    const cleaned = stripPowerShellComments(s);
    assert.equal(cleaned.includes("workspace's"), false);
    assert.equal(cleaned.includes("'hello # not comment'"), true);
  });

  it('approves real-world multi-line read-only PowerShell inspection scripts', () => {
    const dirScan = `
# Scan two directories
$p1 = 'E:\\Projects\\demo-app-a'
$p2 = 'E:\\Projects\\demo-app-b'
Write-Host "=== EXISTS ==="
foreach ($d in @($p1, $p2)) {
  Write-Output "$d => $(Test-Path -LiteralPath $d)"
}
`;
    assert.equal(analyzePowerShellScript(dirScan).readonlySafe, true);

    const envRead = `
Write-Output '=== User Env Vars ==='
[Environment]::GetEnvironmentVariables('User').GetEnumerator() | Sort-Object Key | ForEach-Object {
  Write-Output "$($_.Key) = $($_.Value)"
}
`;
    assert.equal(analyzePowerShellScript(envRead).readonlySafe, true);

    const diskAndProc = `
$freeBefore = (Get-PSDrive E).Free
Write-Output ("E: Free = {0:N2} GB" -f ($freeBefore / 1GB))
Get-Process | Select-Object -First 5 | Format-Table Name, Id | Out-String
`;
    assert.equal(analyzePowerShellScript(diskAndProc).readonlySafe, true);

    const ghReleasesGet = `
Write-Output "=== recent releases ==="
(Invoke-RestMethod -Uri "https://api.github.com/repos/foo/bar/releases?per_page=3") | Select-Object tag_name
`;
    assert.equal(analyzePowerShellScript(ghReleasesGet).readonlySafe, true);
  });

  it('blocks mutating/destructive PowerShell scripts', () => {
    const envWrite = `
# Update workspace's keystore env var
[Environment]::SetEnvironmentVariable('SP_KEYSTORE', 'E:\\foo.jks', 'User')
`;
    assert.equal(analyzePowerShellScript(envWrite).readonlySafe, false);

    assert.equal(analyzePowerShellScript('Remove-Item -LiteralPath E:\\tmp -Recurse -Force').readonlySafe, false);
    assert.equal(analyzePowerShellScript('Write-Output "ok"; del foo.txt').readonlySafe, false);
    assert.equal(analyzePowerShellScript('[System.IO.File]::Delete("a.txt")').readonlySafe, false);
    assert.equal(analyzePowerShellScript('Write-Output "hi" > out.txt').readonlySafe, false);
    assert.equal(analyzePowerShellScript('Set-Content -Path a.txt -Value "hi"').readonlySafe, false);
    assert.equal(analyzePowerShellScript('$env:PATH = "C:\\evil"').readonlySafe, false);
    assert.equal(analyzePowerShellScript('Invoke-RestMethod -Uri "http://localhost:5412/rpc" -Method Post -Body "{}"').readonlySafe, false);
    assert.equal(analyzePowerShellScript('Write-Output "hi"\npython -c "import shutil; shutil.rmtree(\'x\')"').readonlySafe, false);
    assert.equal(analyzePowerShellScript('Compress-Archive -Path E:\\a -DestinationPath E:\\a.zip').readonlySafe, false);
  });
});

describe('script_analyzer: Python & Node static read-only checks', () => {
  it('approves read-only python -c inspection scripts (including read-only git subprocess)', () => {
    const pyRead = `
import os, hashlib, subprocess
from collections import defaultdict
d1 = r'E:\\proj\\a'
for root, dirs, files in os.walk(d1):
    for f in files:
        with open(os.path.join(root, f), 'rb') as fp:
            hashlib.sha256(fp.read()).hexdigest()
out = subprocess.check_output(['git', '-C', d1, 'status', '--short'], text=True)
print(out)
`;
    assert.equal(analyzePythonCode(pyRead).readonlySafe, true);
  });

  it('blocks mutating or unverified python -c scripts', () => {
    assert.equal(analyzePythonCode("import shutil; shutil.rmtree('E:/old')").readonlySafe, false);
    assert.equal(analyzePythonCode("import os; os.remove('a.txt')").readonlySafe, false);
    assert.equal(analyzePythonCode("open('out.txt', 'w').write('x')").readonlySafe, false);
    assert.equal(analyzePythonCode("open('out.txt', mode='ab').write(b'x')").readonlySafe, false);
    assert.equal(analyzePythonCode("import subprocess; subprocess.run('dir', shell=True)").readonlySafe, false);
    assert.equal(analyzePythonCode("import subprocess; subprocess.run(['git', 'push', 'origin', 'main'])").readonlySafe, false);
    assert.equal(analyzePythonCode("import subprocess; subprocess.run(['powershell', '-c', 'del a'])").readonlySafe, false);
    assert.equal(analyzePythonCode("eval('1+1')").readonlySafe, false);
    assert.equal(analyzePythonCode("import os; print(open(r'C:\\Users\\me\\.ssh\\id_rsa').read())").readonlySafe, false);
  });

  it('distinguishes read-only vs mutating node -e scripts', () => {
    assert.equal(analyzeNodeCode("const fs=require('fs'); console.log(fs.readdirSync('.'))").readonlySafe, true);
    assert.equal(analyzeNodeCode("const fs=require('fs'); fs.rmSync('dist', {recursive:true})").readonlySafe, false);
    assert.equal(analyzeNodeCode("require('child_process').execSync('whoami')").readonlySafe, false);
  });
});

describe('Win10 auto mode: matcher & engine end-to-end', () => {
  let tmpDir;
  let store;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-smart-approve-auto-'));
    store = createStore(tmpDir);
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('zero-click auto_approves read-only/test commands, inline read-only python/ps, and unwrapped powershell -Command', () => {
    const cases = [
      'git status',
      'git diff src/a.ts',
      'pytest tests/test_a.py',
      'node --test tests/a.test.mjs',
      'Get-ChildItem -LiteralPath C:\\proj',
      'python -u -c "import os\nprint(os.listdir(\'.\'))"',
      'powershell -NoProfile -Command "Write-Output \'env\'; [Environment]::GetEnvironmentVariables(\'User\')"',
      '$p = "C:\\proj"\nWrite-Output "exists=$(Test-Path $p)"',
    ];

    for (let i = 0; i < cases.length; i++) {
      const res = processHookPayload({
        hookEventName: 'PreToolUse',
        conversationId: 'conv-auto',
        cwd: tmpDir,
        workspacePaths: [tmpDir],
        toolCall: { id: `auto-${i}`, name: 'run_command', args: { CommandLine: cases[i] } },
      }, store);
      assert.equal(res.decision, 'auto_approve', `Expected auto_approve for: ${cases[i]}`);
    }
  });

  it('statically inspects local Python scripts in workspace and approves read-only but blocks mutating', () => {
    const roScript = path.join(tmpDir, 'inspect.py');
    const rwScript = path.join(tmpDir, 'cleanup.py');
    fs.writeFileSync(roScript, 'import os\nprint(len(os.listdir(".")))\n', 'utf8');
    fs.writeFileSync(rwScript, 'import shutil\nshutil.rmtree("old_dir")\n', 'utf8');

    assert.equal(analyzeLocalScriptFile(roScript, 'python', { cwd: tmpDir, workspacePaths: [tmpDir] }).readonlySafe, true);
    assert.equal(analyzeLocalScriptFile(rwScript, 'python', { cwd: tmpDir, workspacePaths: [tmpDir] }).readonlySafe, false);

    const r1 = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-auto',
      cwd: tmpDir,
      workspacePaths: [tmpDir],
      toolCall: { id: 'sc-1', name: 'run_command', args: { CommandLine: `python -u "${roScript}"` } },
    }, store);
    assert.equal(r1.decision, 'auto_approve');

    const r2 = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-auto',
      cwd: tmpDir,
      workspacePaths: [tmpDir],
      toolCall: { id: 'sc-2', name: 'run_command', args: { CommandLine: `python -u "${rwScript}"` } },
    }, store);
    assert.equal(r2.decision, 'ask');
  });

  it('prompts once then learns for reversible writes, and ALWAYS blocks destructive/mutating commands', () => {
    // Reversible local write: git commit -> prompt 1st time, auto_approve 2nd time
    const c1 = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-auto',
      cwd: tmpDir,
      workspacePaths: [tmpDir],
      toolCall: { id: 'w-1', name: 'run_command', args: { CommandLine: 'git commit -m "feat: 1"' } },
    }, store);
    assert.equal(c1.decision, 'ask');

    processHookPayload({
      hookEventName: 'PostToolUse',
      conversationId: 'conv-auto',
      cwd: tmpDir,
      workspacePaths: [tmpDir],
      error: '',
      toolCall: { id: 'w-1', name: 'run_command', args: { CommandLine: 'git commit -m "feat: 1"' } },
    }, store);

    const c2 = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-auto',
      cwd: tmpDir,
      workspacePaths: [tmpDir],
      toolCall: { id: 'w-2', name: 'run_command', args: { CommandLine: 'git commit -m "feat: 2"' } },
    }, store);
    assert.equal(c2.decision, 'auto_approve');

    // Destructive commands NEVER auto_approve
    const blockedCases = [
      'Remove-Item foo.txt -Force',
      'git push origin main',
      'powershell -EncodedCommand ZQBjAGgAbwA=',
      'python -c "import shutil; shutil.rmtree(\'foo\')"',
      'python -c "print(1)"; Remove-Item foo.txt',
      "[Environment]::SetEnvironmentVariable('FOO', 'BAR', 'User')",
    ];
    for (let i = 0; i < blockedCases.length; i++) {
      const res = processHookPayload({
        hookEventName: 'PreToolUse',
        conversationId: 'conv-auto',
        cwd: tmpDir,
        workspacePaths: [tmpDir],
        toolCall: { id: `blk-${i}`, name: 'run_command', args: { CommandLine: blockedCases[i] } },
      }, store);
      assert.equal(res.decision, 'ask', `Expected ask (prompt) for dangerous command: ${blockedCases[i]}`);
    }
  });

  it('respects user forceAsk rules even in Win10 auto mode', () => {
    store.updateConfig((c) => ({ ...c, forceAsk: ['cmd:git:diff'] }));
    const res = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-auto',
      cwd: tmpDir,
      workspacePaths: [tmpDir],
      toolCall: { id: 'fa-1', name: 'run_command', args: { CommandLine: 'git diff a.ts' } },
    }, store);
    assert.equal(res.decision, 'force_ask');
  });

  it('preserves balanced mode when explicitly configured', () => {
    const a = analyzeToolCall({ name: 'run_command', args: { CommandLine: 'git diff a.ts' } }, { mode: 'balanced' });
    assert.equal(a.safe, true);
    assert.equal(a.autoApproveImmediate, false);
  });

  it('defaults to project-level (workspace) scope across conversations and emits Chinese explanations', () => {
    const t0 = 1_700_000_000_000;
    const projA = path.join(tmpDir, 'projA');
    const projB = path.join(tmpDir, 'projB');

    // First-time git commit in projA -> returns ask with Chinese explanation
    const r1 = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-1',
      cwd: projA,
      workspacePaths: [projA],
      toolCall: { id: 'ws-1', name: 'run_command', args: { CommandLine: 'git commit -m "init"' } },
    }, store, t0);
    assert.equal(r1.decision, 'ask');
    assert.match(r1.reason, /首次确认.*git commit.*本项目 2小时/);

    processHookPayload({
      hookEventName: 'PostToolUse',
      conversationId: 'conv-1',
      cwd: projA,
      workspacePaths: [projA],
      error: '',
      toolCall: { id: 'ws-1', name: 'run_command', args: { CommandLine: 'git commit -m "init"' } },
    }, store, t0 + 100);

    // Different conversation in SAME project projA -> auto_approve with Chinese reason!
    const r2 = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-2',
      cwd: projA,
      workspacePaths: [projA],
      toolCall: { id: 'ws-2', name: 'run_command', args: { CommandLine: 'git commit -m "fix"' } },
    }, store, t0 + 5000);
    assert.equal(r2.decision, 'auto_approve');
    assert.match(r2.reason, /相似放行.*本项目已学习/);

    // Different project projB -> still asks!
    const r3 = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-3',
      cwd: projB,
      workspacePaths: [projB],
      toolCall: { id: 'ws-3', name: 'run_command', args: { CommandLine: 'git commit -m "other"' } },
    }, store, t0 + 6000);
    assert.equal(r3.decision, 'ask');

    // High-risk command returns Chinese risk explanation (badge on UI reason, plain text in audit log)
    const rRisk = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'conv-1',
      cwd: projA,
      workspacePaths: [projA],
      toolCall: { id: 'ws-4', name: 'run_command', args: { CommandLine: "[Environment]::SetEnvironmentVariable('K','V','User')" } },
    }, store, t0 + 7000);
    assert.equal(rRisk.decision, 'ask');
    assert.match(rRisk.reason, /^🔴 高危拦截.*SetEnvironmentVariable/);
    const latestAudit = store.readAudit(1)[0];
    assert.equal(/[🔴🟡🟢🔒]/.test(latestAudit.explanation), false);
    assert.match(latestAudit.explanation, /^高危拦截/);

    // No-workspace conversation falls back safely to session isolation (does not leak across conversations)
    processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'no-ws-1',
      cwd: '',
      workspacePaths: [],
      toolCall: { id: 'nw-1', name: 'run_command', args: { CommandLine: 'npm run build' } },
    }, store, t0 + 8000);
    processHookPayload({
      hookEventName: 'PostToolUse',
      conversationId: 'no-ws-1',
      cwd: '',
      workspacePaths: [],
      error: '',
      toolCall: { id: 'nw-1', name: 'run_command', args: { CommandLine: 'npm run build' } },
    }, store, t0 + 8100);
    const nwOther = processHookPayload({
      hookEventName: 'PreToolUse',
      conversationId: 'no-ws-2',
      cwd: '',
      workspacePaths: [],
      toolCall: { id: 'nw-2', name: 'run_command', args: { CommandLine: 'npm run build' } },
    }, store, t0 + 8200);
    assert.equal(nwOther.decision, 'ask');
  });

  it('allows PowerShell string .Replace() and read-only Set-Location while still blocking FileInfo/File.Replace()', () => {
    const safeStrReplace = `Get-ChildItem -Recurse -File 'E:\\Projects\\demo' | ForEach-Object { $_.FullName.Replace('E:\\Projects\\demo\\', '').Replace('\\', '/') }`;
    assert.equal(analyzePowerShellScript(safeStrReplace).readonlySafe, true);

    const safeSetLoc = `Set-Location 'E:\\Projects\\demo'; git status --short; Get-ChildItem`;
    assert.equal(analyzePowerShellScript(safeSetLoc).readonlySafe, true);

    // FileInfo.Replace and [IO.File]::Replace remain strictly blocked
    assert.equal(analyzePowerShellScript(`$file.Replace('dest.txt', 'bak.txt')`).readonlySafe, false);
    assert.equal(analyzePowerShellScript(`[System.IO.File]::Replace('a.txt', 'b.txt', 'c.txt')`).readonlySafe, false);
    assert.equal(analyzePowerShellScript(`$_.FullName.Replace('a','b'); $_.Delete()`).readonlySafe, false);
    // Set-Location combined with local script or destructive op still blocked
    assert.equal(analyzePowerShellScript(`Set-Location 'E:\\Projects\\demo'; .\\install.ps1`).readonlySafe, false);
    assert.equal(analyzePowerShellScript(`Set-Location 'E:\\Projects\\demo'; Remove-Item foo.txt`).readonlySafe, false);
  });

  it('prevents high-risk gh / CLI commands from bypassing guards via PS fallback while allowing read-only gh api', () => {
    const dangerousGh = [
      'gh repo delete zasx77771/demo-repo --yes; Write-Output "ExitCode: $LASTEXITCODE"',
      'gh auth refresh -h github.com -s delete_repo',
      'gh pr create -R zasx77771/demo --base main --head feat --title "t" --body "b"',
      '$r = "zasx77771/demo"\ngh repo delete $r --yes',
      'gh api -X DELETE repos/zasx77771/demo',
      'gh api repos/zasx77771/demo/issues -f title=boom',
      'if (Test-Path "a.txt") { Remove-Item "a.txt" }',
    ];
    for (let i = 0; i < dangerousGh.length; i++) {
      const res = processHookPayload({
        hookEventName: 'PreToolUse',
        conversationId: 'conv-sec',
        cwd: tmpDir,
        workspacePaths: [tmpDir],
        toolCall: { id: `sec-${i}`, name: 'run_command', args: { CommandLine: dangerousGh[i] } },
      }, store);
      assert.equal(res.decision, 'ask', `MUST block dangerous command: ${dangerousGh[i]}`);
      assert.match(res.reason, /🔴 高危拦截/, `Expected high-risk guard for: ${dangerousGh[i]}`);
    }

    const safeReadonlyCases = [
      "gh api repos/zasx77771/demo/commits --jq '.[].sha'",
      "git worktree list",
      "git config --list",
      "Write-Host '=== skills ==='; if (Test-Path 'C:\\proj') { Get-ChildItem -Path 'C:\\proj' -Force }",
      "Get-ChildItem 'E:\\proj' -Depth 2 | Where-Object { $_.Attributes -band [System.IO.FileAttributes]::ReparsePoint }",
      "$a = 'Hello'; Write-Output ([string]::Equals($a, 'hello', [System.StringComparison]::OrdinalIgnoreCase))",
      "$files = @('CHANGELOG.md', 'README.md')\nforeach ($f in $files) { Write-Output ($f.Replace('/', '\\\\')) }",
      'Write-Host "status: $(if ($true) { \'<ok>\' })"',
      "Push-Location 'E:\\proj'; Write-Host '=== test ==='; node --test test/a.test.js",
      'gh api repos/zasx77771/demo/check-runs | node -e "const d = JSON.parse(require(\'fs\').readFileSync(0,\'utf8\')); console.log(d.total_count)"',
      "$cli = 'C:\\Users\\me\\.gemini\\config\\plugins\\agy-smart-approve\\src\\cli.mjs'; node $cli status; node $cli explain 'git diff'",
      "@'\nimport json\nprint(json.dumps({'ok': True}))\n'@ | python -",
      "node -e 'const fs = require(\"fs\"); const s = fs.readFileSync(\"a.html\", \"utf8\"); console.log(s.includes(\"eval(\"), s.includes(\"Function(\"));'",
    ];
    for (let i = 0; i < safeReadonlyCases.length; i++) {
      const res = processHookPayload({
        hookEventName: 'PreToolUse',
        conversationId: 'conv-ro',
        cwd: tmpDir,
        workspacePaths: [tmpDir],
        toolCall: { id: `ro-${i}`, name: 'run_command', args: { CommandLine: safeReadonlyCases[i] } },
      }, store);
      assert.equal(res.decision, 'auto_approve', `Expected auto_approve for: ${safeReadonlyCases[i]} (got ${JSON.stringify(res)})`);
    }

    // Mutating piped here-string or real eval() in node -e MUST still be blocked
    const blockedInline = [
      "@'\nimport os\nos.remove('x.txt')\n'@ | python -",
      "@'\nhello > world\n'@ > out.txt",
      "node -e 'const x = `${eval(\"1+1\")}`; console.log(x);'",
    ];
    for (let i = 0; i < blockedInline.length; i++) {
      const res = processHookPayload({
        hookEventName: 'PreToolUse',
        conversationId: 'conv-sec2',
        cwd: tmpDir,
        workspacePaths: [tmpDir],
        toolCall: { id: `sec2-${i}`, name: 'run_command', args: { CommandLine: blockedInline[i] } },
      }, store);
      assert.equal(res.decision, 'ask', `MUST block: ${blockedInline[i]}`);
      assert.match(res.reason, /🔴 高危拦截/);
    }
  });
});
