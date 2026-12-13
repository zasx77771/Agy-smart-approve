import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  detectUnsafeConstructs,
  parseCommandLine,
  splitCompoundCommand,
  tokenizeSegment,
} from '../src/command_parser.mjs';

describe('command_parser: safety detection', () => {
  it('allows normal PowerShell and POSIX commands with quotes and harmless redirects', () => {
    assert.equal(detectUnsafeConstructs('git diff "src/a b.ts"').unsafe, false);
    assert.equal(detectUnsafeConstructs("Get-Content 'C:\\my dir\\foo.txt' | Select-Object -First 20").unsafe, false);
    assert.equal(detectUnsafeConstructs('pytest tests/test_a.py 2>&1').unsafe, false);
    assert.equal(detectUnsafeConstructs('git status 2>$null').unsafe, false);
    assert.equal(detectUnsafeConstructs('npm test >/dev/null').unsafe, false);
    assert.equal(detectUnsafeConstructs('Write-Output "line1`nline2"').unsafe, false);
  });

  it('blocks command substitution, process substitution, backticks, and .NET static calls', () => {
    assert.equal(detectUnsafeConstructs('git log $(whoami)').reason, 'command_substitution');
    assert.equal(detectUnsafeConstructs('echo "hi $(Remove-Item foo)"').reason, 'command_substitution');
    assert.equal(detectUnsafeConstructs('echo @(Get-Process)').reason, 'subexpression_array');
    assert.equal(detectUnsafeConstructs('diff <(cat a) <(cat b)').reason, 'process_substitution');
    assert.equal(detectUnsafeConstructs('git log `whoami`').reason, 'backtick_substitution');
    assert.equal(detectUnsafeConstructs('[System.IO.File]::Delete("a.txt")').reason, 'dotnet_static_call');
  });

  it('allows literal $(...) inside single quotes', () => {
    assert.equal(detectUnsafeConstructs("rg '$(foo)' src/").unsafe, false);
  });

  it('blocks file write redirections and unbalanced quotes/braces', () => {
    assert.equal(detectUnsafeConstructs('git log > out.txt').reason, 'file_redirection');
    assert.equal(detectUnsafeConstructs('echo bad >> ~/.ssh/authorized_keys').reason, 'file_redirection');
    assert.equal(detectUnsafeConstructs('git diff "unterminated').reason, 'unbalanced_quotes');
    assert.equal(detectUnsafeConstructs("Where-Object { $_.Name -eq 'a'").reason, 'unbalanced_braces');
  });
});

describe('command_parser: splitting and tokenization', () => {
  it('splits compound commands while preserving operators inside quotes and braces', () => {
    const segs = splitCompoundCommand('git status; git diff "a;b|c.ts" | Select-Object -First 10');
    assert.equal(segs.length, 3);
    assert.equal(segs[0].raw, 'git status');
    assert.equal(segs[0].operatorBefore, null);
    assert.equal(segs[1].raw, 'git diff "a;b|c.ts"');
    assert.equal(segs[1].operatorBefore, ';');
    assert.equal(segs[2].raw, 'Select-Object -First 10');
    assert.equal(segs[2].operatorBefore, '|');
  });

  it('strips harmless redirects during tokenization', () => {
    const toks = tokenizeSegment('pytest tests/a.py 2>&1 > $null');
    assert.deepEqual(toks.map(t => t.value), ['pytest', 'tests/a.py']);
  });

  it('rejects PowerShell variable assignments and dynamic call operators', () => {
    assert.equal(parseCommandLine('$x = Get-Date').unsafeReason, 'variable_assignment');
    assert.equal(parseCommandLine('& $cmd arg1').unsafeReason, 'dynamic_call_operator');
    assert.equal(parseCommandLine('$myCmd --flag').unsafeReason, 'dynamic_executable');
  });

  it('unwraps literal PowerShell & call operator cleanly', () => {
    const parsed = parseCommandLine('& "git" status');
    assert.equal(parsed.ok, true);
    assert.deepEqual(parsed.segments[0].tokens.map(t => t.value), ['git', 'status']);
  });
});
