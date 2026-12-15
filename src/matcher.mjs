/**
 * Similarity signature extractor and safety classifier for Antigravity tools.
 * Supports:
 * - run_command (strict / balanced / relaxed modes, PowerShell + POSIX + dev CLIs)
 * - read_file / write_file / edit_file (optional, grouped by parent directory with sensitive-path guard)
 * - call_mcp_tool / mcp_* (optional, grouped by server/tool or server/*)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseCommandLine } from './command_parser.mjs';
import {
  analyzeLocalScriptFile,
  analyzeNodeCode,
  analyzePowerShellScript,
  analyzePythonCode,
  extractInlineInvocation,
} from './script_analyzer.mjs';

// Executables that MUST NEVER be auto-approved by similarity in any mode
const HARD_BLOCKED_COMMANDS = new Set([
  // Filesystem deletion / destructive disk ops
  'rm', 'rmdir', 'rd', 'del', 'erase', 'remove-item', 'ri', 'clear-content', 'clc',
  'clear-item', 'format', 'diskpart', 'shred', 'dd', 'mkfs', 'fdisk', 'srm',
  // Privilege escalation / OS & security mutation
  'sudo', 'su', 'runas', 'doas', 'chmod', 'chown', 'chgrp', 'icacls', 'takeown',
  'cacls', 'reg', 'regedit', 'set-executionpolicy', 'set-acl', 'sc', 'schtasks',
  'bcdedit', 'shutdown', 'restart-computer', 'stop-computer', 'stop-process',
  'kill', 'pkill', 'killall', 'taskkill', 'spps', 'msiexec', 'wmic', 'cipher',
  'vssadmin', 'wbadmin', 'netsh', 'route', 'iptables', 'ufw', 'firewall-cmd',
  'remove-itemproperty', 'uninstall-package', 'uninstall-module',
  'disable-scheduledtask', 'unregister-scheduledtask',
  // Dynamic execution / nested evaluators / iterators
  'iex', 'invoke-expression', 'invoke-command', 'icm', 'eval', 'exec',
  'start-process', 'saps', 'start', 'foreach-object', '%', 'foreach', 'xargs',
  // Remote shells / file transfer
  'ssh', 'scp', 'sftp', 'ftp', 'rsync', 'nc', 'ncat', 'netcat', 'telnet',
  // Ephemeral remote package runners
  'npx', 'pnpx', 'bunx',
]);

// PowerShell aliases mapped to canonical lowercase cmdlet names
const PS_ALIAS_MAP = new Map([
  ['gci', 'get-childitem'],
  ['dir', 'get-childitem'],
  ['gc', 'get-content'],
  ['cat', 'get-content'],
  ['type', 'get-content'],
  ['sls', 'select-string'],
  ['gl', 'get-location'],
  ['pwd', 'get-location'],
  ['echo', 'write-output'],
  ['write', 'write-output'],
  ['select', 'select-object'],
  ['where', 'where-object'],
  ['?', 'where-object'],
  ['sort', 'sort-object'],
  ['ft', 'format-table'],
  ['fl', 'format-list'],
  ['fw', 'format-wide'],
  ['measure', 'measure-object'],
  ['gps', 'get-process'],
  ['ps', 'get-process'],
  ['gsv', 'get-service'],
  ['gcm', 'get-command'],
  ['gm', 'get-member'],
  ['gv', 'get-variable'],
  ['gi', 'get-item'],
  ['gp', 'get-itemproperty'],
  ['gpv', 'get-itempropertyvalue'],
  ['diff', 'compare-object'],
  ['cp', 'copy-item'],
  ['copy', 'copy-item'],
  ['mv', 'move-item'],
  ['move', 'move-item'],
  ['ren', 'rename-item'],
  ['ni', 'new-item'],
  ['md', 'new-item'],
  ['mkdir', 'new-item'],
  ['scb', 'set-clipboard'],
  ['gcb', 'get-clipboard'],
  ['iwr', 'invoke-webrequest'],
  ['irm', 'invoke-restmethod'],
  ['cd', 'set-location'],
  ['sl', 'set-location'],
  ['pushd', 'push-location'],
  ['popd', 'pop-location'],
  ['sleep', 'start-sleep'],
]);

const PS_READONLY_CMDLET_EXCEPTIONS = new Set([
  'set-location',
  'push-location',
  'pop-location',
  'start-sleep',
]);

const PS_READONLY_VERBS = new Set([
  'get', 'test', 'select', 'find', 'measure', 'resolve', 'split', 'join',
  'format', 'out', 'convertto', 'convertfrom', 'compare', 'show', 'trace',
  'write', 'group', 'read', 'search',
]);

const PS_LOCAL_WRITE_VERBS = new Set([
  'new', 'set', 'copy', 'move', 'rename', 'add', 'update', 'export', 'import',
]);

const PS_PIPE_FILTERS = new Set([
  'select-object', 'sort-object', 'format-table', 'format-list', 'format-wide',
  'out-string', 'measure-object', 'select-string', 'group-object',
  'convertto-json', 'convertto-csv', 'convertfrom-json', 'convertfrom-csv',
  'get-unique', 'where-object',
]);

const POSIX_PIPE_FILTERS = new Set([
  'head', 'tail', 'grep', 'egrep', 'fgrep', 'rg', 'findstr', 'sort', 'uniq',
  'wc', 'cut', 'tr', 'jq', 'yq', 'nl', 'column', 'more', 'less',
]);

const READONLY_SINGLE_TOOLS = new Set([
  'ls', 'rg', 'ripgrep', 'fd', 'ag', 'jq', 'yq', 'tree', 'which', 'where',
  'whoami', 'hostname', 'ver', 'uname', 'head', 'tail', 'wc', 'grep', 'findstr',
  'stat', 'file', 'du', 'df', 'env', 'printenv', 'date', 'uptime',
  // Test / lint / typecheck tools (read-only / verification tier)
  'pytest', 'vitest', 'jest', 'mocha', 'ava', 'tsc', 'eslint', 'prettier',
  'biome', 'oxlint', 'ruff', 'mypy', 'pyright', 'flake8', 'black', 'isort',
  'pylint', 'stylelint', 'shellcheck', 'hadolint',
]);

const BUILD_SINGLE_TOOLS = new Set([
  'make', 'cmake', 'ninja', 'gradle', 'gradlew', 'mvn', 'mvnw', 'msbuild',
  'clang', 'gcc', 'g++', 'rustc', 'javac', 'esbuild', 'vite', 'webpack',
  'rollup', 'turbo', 'nx',
]);

const SUBCOMMAND_CLIS = new Set([
  'git', 'npm', 'pnpm', 'yarn', 'bun', 'cargo', 'go', 'dotnet', 'uv', 'pip',
  'pip3', 'poetry', 'conda', 'docker', 'podman', 'kubectl', 'helm', 'gh',
  'winget', 'choco', 'scoop', 'terraform', 'tofu', 'pulumi', 'az', 'gcloud',
  'aws', 'net', 'composer', 'bundle', 'mix', 'flutter', 'dart', 'swift',
]);

const RUNTIME_TOOLS = new Set([
  'node', 'nodejs', 'python', 'python3', 'py', 'tsx', 'ts-node', 'deno', 'ruby', 'perl', 'php',
]);

const KNOWN_CLI_BASENAMES = new Set([
  ...HARD_BLOCKED_COMMANDS,
  ...PS_ALIAS_MAP.keys(),
  ...READONLY_SINGLE_TOOLS,
  ...BUILD_SINGLE_TOOLS,
  ...SUBCOMMAND_CLIS,
  ...RUNTIME_TOOLS,
  'powershell', 'pwsh', 'cmd', 'sh', 'bash', 'zsh', 'fish', 'dash',
  'curl', 'wget', 'tar', 'find', 'git',
]);

const SENSITIVE_PATH_PATTERNS = [
  /(?:^|\/)\.ssh(?:\/|$)/i,
  /(?:^|\/)\.aws(?:\/|$)/i,
  /(?:^|\/)\.gnupg(?:\/|$)/i,
  /(?:^|\/)\.kube(?:\/|$)/i,
  /(?:^|\/)\.docker\/config\.json$/i,
  /(?:^|\/)\.npmrc$/i,
  /(?:^|\/)\.pypirc$/i,
  /(?:^|\/)\.netrc$/i,
  /(?:^|\/)\.git-credentials$/i,
  /(?:^|\/)\.env(?:\.[^/]*)?$/i,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$/i,
  /(?:^|\/)credentials(?:\.[^/]*)?\.json$/i,
  /(?:^|\/)secrets?(?:\.[^/]*)?\.(?:json|ya?ml|toml|env|txt)$/i,
  /\.(?:pem|key|p12|pfx|kdbx|keystore|jks)$/i,
  /(?:^|\/)ntuser\.dat$/i,
  /(?:^|\/)\.gemini\/config\/config\.json$/i,
  /(?:^|\/)\.(?:gemini|cursor|claude|codeium)(?:\/[^/]+)*\/mcp_config\.json$/i,
  /^c:\/windows\/system32(?:\/|$)/i,
  /^\/etc\/(?:passwd|shadow|sudoers)(?:\/|$)/i,
];

// Built-in Antigravity skill & MCP schema directories (read-only documentation)
const TRUSTED_AGY_READONLY_DOC_PATTERNS = [
  /(?:^|\/)\.gemini\/antigravity\/builtin\/skills(?:\/|$)/i,
  /(?:^|\/)\.gemini\/antigravity\/mcp(?:\/|$)/i,
  /(?:^|\/)\.agents\/skills(?:\/|$)/i,
  /(?:^|\/)\.gemini\/config\/plugins\/[^/]+\/skills(?:\/|$)/i,
];

const SYSTEM_WRITE_BLOCKED_PATTERNS = [
  /^c:\/windows(?:\/|$)/i,
  /^c:\/program files(?: \(x86\))?(?:\/|$)/i,
  /^c:\/programdata(?:\/|$)/i,
  /(?:^|\/)\.gemini\/config(?:\/|$)/i,
  /(?:^|\/)\.gitconfig$/i,
  /^\/(?:etc|usr|bin|sbin|system|library)(?:\/|$)/i,
];

const KNOWN_COMPOUND_MCP_SERVERS = [
  'agy-fast_fast',
  'agy-beautify_agy-dsh-subagent',
  'agy-win-sandbox_sandbox',
];

const MCP_VERB_BOUNDARY_RE =
  /_((?:list|get|read|search|query|find|fetch|describe|inspect|view|show|check|status|info|count|stat|stats|ping|health|version|help|explain|preview|diff|log|logs|lookup|resolve|validate|verify|batch|quick|artifact|create|update|edit|write|apply|publish|add|set|draft|comment|upload|open|delete|remove|drop|destroy|purge|truncate|wipe|clear|reset|revoke|uninstall|send|reply|post|charge|pay|refund|transfer|payout|deploy|share|grant|exec|execute|eval|run|dsh|kill|terminate|shutdown)(?:_|$))/i;

const MCP_HIGH_RISK_TOOL_RE =
  /^(?:(?:bulk_|batch_|force_|hard_)?(?:delete|remove|rm|drop|destroy|purge|truncate|wipe|clear_all|reset|revoke|uninstall|send|reply_email|post_tweet|charge|pay|refund|transfer|payout|deploy|share|grant|set_permission|change_permission|exec|execute|eval|run_command|run_shell|dsh_run|kill|terminate|shutdown)(?:$|_)|.*_(?:delete|remove|drop|destroy|purge|truncate|wipe|revoke|uninstall|send|charge|pay|refund|transfer|payout|deploy|share|exec|execute|eval|kill|terminate|shutdown)$)/i;

const MCP_READONLY_TOOL_RE =
  /^(?:list|get|read|search|query|find|fetch|describe|inspect|view|show|check|status|info|doctor|count|stat|stats|ping|health|version|help|explain|preview|diff|log|logs|lookup|resolve|validate|verify|batch_search|read_slices|quick_outline|artifact_guide|dsh_status|dsh_info)(?:$|_)/i;

const MCP_READONLY_SUFFIX_RE =
  /_(?:status|info|list|guide|outline|search|preview|diff|logs|resources|resource|doctor|models|sessions|health|version|checks|stats|count)$/i;

/**
 * Normalize executable token into canonical name and whether it's a path to a local script.
 */
function normalizeExecutable(rawToken) {
  const normalized = String(rawToken || '').replace(/\\/g, '/');
  const hasPathSep = normalized.includes('/');
  const baseWithExt = hasPathSep ? normalized.slice(normalized.lastIndexOf('/') + 1) : normalized;
  const lowerBase = baseWithExt.toLowerCase();
  const stripped = lowerBase.replace(/\.(?:exe|cmd|bat|com)$/i, '');

  if (KNOWN_CLI_BASENAMES.has(stripped) || /^[a-z]+-[a-z0-9]+$/i.test(stripped)) {
    return { name: stripped, isLocalPath: false, fullNormalized: normalized.toLowerCase() };
  }

  return {
    name: hasPathSep ? normalized.toLowerCase() : stripped,
    isLocalPath: hasPathSep || /\.(?:ps1|sh|py|js|mjs|cjs)$/i.test(lowerBase),
    fullNormalized: normalized.toLowerCase(),
  };
}

/**
 * Validate a PowerShell Where-Object scriptblock is strictly a simple read-only predicate.
 */
function isSafeWhereScriptblock(argVal) {
  if (!argVal.startsWith('{') || !argVal.endsWith('}')) return true;
  const inner = argVal.slice(1, -1);
  // Reject statement chaining, call operator, method calls `(`, assignments, or destructive verbs
  if (/[;&|`()]/.test(inner)) return false;
  if (/(?:^|\s)(?:remove|del|rm|set|new|clear|stop|kill|iex|invoke|start)-?/i.test(inner)) return false;
  return true;
}

/**
 * Check if a piped segment is a transparent read-only filter.
 */
function isSafePipeFilter(segment) {
  if (segment.operatorBefore !== '|') return false;
  const toks = segment.tokens;
  if (toks.length === 0) return false;

  const exe = normalizeExecutable(toks[0].value);
  const canonicalPs = PS_ALIAS_MAP.get(exe.name) || exe.name;

  if (PS_PIPE_FILTERS.has(canonicalPs)) {
    if (canonicalPs === 'where-object') {
      for (let i = 1; i < toks.length; i++) {
        if (!isSafeWhereScriptblock(toks[i].value)) return false;
      }
    } else {
      // Other PS pipe filters should not carry arbitrary scriptblocks with commands
      for (let i = 1; i < toks.length; i++) {
        if (toks[i].value.startsWith('{') && !isSafeWhereScriptblock(toks[i].value)) {
          return false;
        }
      }
    }
    return true;
  }

  if (POSIX_PIPE_FILTERS.has(exe.name)) {
    // Reject output-file flags like `sort -o file`
    if (exe.name === 'sort' && toks.some(t => t.value === '-o' || t.value.startsWith('--output'))) {
      return false;
    }
    return true;
  }

  return false;
}

/**
 * Extract the signature and safety classification for a single parsed command segment.
 * Returns:
 * - { safe: false, blockedReason: string }
 * - { safe: true, transparentFilter: true }
 * - { safe: true, signature: string, tier: 'readonly'|'write', learnable: boolean }
 */
export function classifySegment(segment, mode = 'balanced') {
  const toks = segment.tokens;
  if (!toks || toks.length === 0) {
    return { safe: false, blockedReason: 'empty_segment' };
  }

  if (isSafePipeFilter(segment)) {
    return { safe: true, transparentFilter: true, signature: null, tier: 'readonly', learnable: false };
  }

  const exe = normalizeExecutable(toks[0].value);
  const rawName = exe.name;
  const args = toks.slice(1).map(t => t.value);
  const lowerArgs = args.map(a => a.toLowerCase());

  // 1. Hard-blocked executables
  if (HARD_BLOCKED_COMMANDS.has(rawName)) {
    return { safe: false, blockedReason: `blocked_command:${rawName}` };
  }

  // 2. Nested shells (powershell/pwsh/cmd/sh/bash/zsh)
  if (['powershell', 'pwsh', 'cmd', 'sh', 'bash', 'zsh', 'fish', 'dash'].includes(rawName)) {
    const isVersionOnly = args.length === 1 && (lowerArgs[0] === '--version' || lowerArgs[0] === '-v');
    if (isVersionOnly) {
      return { safe: true, signature: `cmd:${rawName}:info`, tier: 'readonly', learnable: true };
    }
    return { safe: false, blockedReason: `nested_shell:${rawName}` };
  }

  // 3. Special dangerous flags on `find` / `tar`
  if (rawName === 'find') {
    if (lowerArgs.some(a => ['-exec', '-execdir', '-delete', '-ok', '-okdir'].includes(a))) {
      return { safe: false, blockedReason: 'find_dangerous_flag' };
    }
    return { safe: true, signature: 'cmd:find', tier: 'readonly', learnable: true };
  }
  if (rawName === 'tar') {
    if (lowerArgs.some(a => a.startsWith('--to-command') || a.startsWith('--checkpoint-action'))) {
      return { safe: false, blockedReason: 'tar_dangerous_flag' };
    }
    if (mode === 'strict') {
      return { safe: false, blockedReason: 'strict_mode_non_readonly' };
    }
    return { safe: true, signature: 'cmd:tar', tier: 'write', learnable: true };
  }

  // 4. HTTP clients (curl / wget / Invoke-WebRequest / Invoke-RestMethod)
  const canonicalHttp = PS_ALIAS_MAP.get(rawName) || rawName;
  if (['curl', 'wget', 'invoke-webrequest', 'invoke-restmethod'].includes(canonicalHttp)) {
    const mutating = lowerArgs.some((a, idx) => {
      const next = lowerArgs[idx + 1] || '';
      if (['-d', '--data', '--data-raw', '--data-binary', '--data-urlencode', '-f', '--form', '-t', '--upload-file', '-o', '--output', '-outfile', '-body', '-infile'].includes(a)) {
        return true;
      }
      if ((a === '-x' || a === '--request' || a === '-method') && !['get', 'head', 'options'].includes(next)) {
        return true;
      }
      if (/^-(?:x|request)(?:post|put|delete|patch)$/i.test(a)) {
        return true;
      }
      return false;
    });
    if (mutating) {
      return { safe: false, blockedReason: `http_mutating:${canonicalHttp}` };
    }
    if (mode === 'strict') {
      return { safe: false, blockedReason: 'strict_mode_network' };
    }
    return { safe: true, signature: `cmd:http:${canonicalHttp}:get`, tier: 'readonly', learnable: true };
  }

  // 5. Git (special security rules for `-c`, destructive subcommands/flags)
  if (rawName === 'git') {
    return classifyGit(args, lowerArgs, mode);
  }

  // 6. Package managers (npm / pnpm / yarn / bun)
  if (['npm', 'pnpm', 'yarn', 'bun'].includes(rawName)) {
    return classifyPackageManager(rawName, args, lowerArgs, mode);
  }

  // 7. Other multi-subcommand CLIs (cargo, go, docker, kubectl, gh, uv, pip, dotnet, ...)
  if (SUBCOMMAND_CLIS.has(rawName)) {
    return classifySubcommandCli(rawName, args, lowerArgs, mode);
  }

  // 8. Script / language runtimes (node, python, py, deno, tsx, ...)
  if (RUNTIME_TOOLS.has(rawName)) {
    return classifyRuntime(rawName, args, lowerArgs, mode);
  }

  // 9. PowerShell Cmdlets & Aliases (Verb-Noun)
  const canonicalPs = PS_ALIAS_MAP.get(rawName) || rawName;
  const psVerbMatch = canonicalPs.match(/^([a-z]+)-([a-z0-9]+)$/);
  if (psVerbMatch) {
    return classifyPowerShellCmdlet(canonicalPs, psVerbMatch[1], args, mode);
  }

  // 10. Known read-only / test / lint tools
  if (READONLY_SINGLE_TOOLS.has(rawName)) {
    return { safe: true, signature: `cmd:${rawName}`, tier: 'readonly', learnable: true };
  }

  // 11. Known build tools
  if (BUILD_SINGLE_TOOLS.has(rawName)) {
    if (mode === 'strict') {
      return { safe: false, blockedReason: 'strict_mode_build_tool' };
    }
    return { safe: true, signature: `cmd:${rawName}`, tier: 'write', learnable: true };
  }

  // 11.5 Shell control-flow keywords (e.g. PowerShell `if (...) { ... }`)
  if (['if', 'elseif', 'else', 'while', 'until', 'for', 'switch', 'try', 'catch', 'finally', 'function', 'filter', 'do'].includes(rawName)) {
    if (rawName === 'if' && analyzePowerShellScript(segment.raw).readonlySafe) {
      return { safe: true, signature: 'cmd:ps:if-readonly', tier: 'readonly', learnable: true };
    }
    return { safe: false, blockedReason: `ps_control_flow:${rawName}` };
  }

  // 12. Unknown / local scripts
  if (exe.isLocalPath) {
    if (mode === 'strict') {
      return { safe: false, blockedReason: 'strict_mode_local_script' };
    }
    return {
      safe: true,
      signature: `cmd:script:${exe.fullNormalized}`,
      tier: 'write',
      learnable: true,
    };
  }

  // Unknown bare command: only learnable in relaxed mode or as exact command name in balanced?
  // In strict mode, do not auto-approve unknown commands.
  if (mode === 'strict') {
    return { safe: false, blockedReason: `strict_mode_unknown:${rawName}` };
  }
  return {
    safe: true,
    signature: `cmd:other:${rawName}`,
    tier: 'write',
    learnable: true,
  };
}

function classifyGit(args, lowerArgs, mode) {
  // Block git flags that execute arbitrary helpers (case-sensitive: `-c` is config override, `-C` is directory)
  for (let i = 0; i < args.length; i++) {
    const raw = args[i];
    const a = lowerArgs[i];
    if (
      raw === '-c' ||
      raw.startsWith('-c=') ||
      a.startsWith('--config-env') ||
      a.startsWith('--exec-path') ||
      a.startsWith('--upload-pack') ||
      a.startsWith('--receive-pack')
    ) {
      return { safe: false, blockedReason: 'git_dangerous_flag' };
    }
  }

  // Locate git subcommand, skipping only safe global flags (-C <dir>, --no-pager, --paginate, -p, --bare)
  let subIdx = 0;
  while (subIdx < args.length) {
    const raw = args[subIdx];
    const a = lowerArgs[subIdx];
    if (raw === '-c') return { safe: false, blockedReason: 'git_dangerous_flag' };
    if (raw === '-C' || a === '--git-dir' || a === '--work-tree') {
      subIdx += 2;
      continue;
    }
    if (a.startsWith('-')) {
      subIdx += 1;
      continue;
    }
    break;
  }

  const sub = lowerArgs[subIdx] || '';
  const rest = lowerArgs.slice(subIdx + 1);

  if (!sub) {
    if (lowerArgs.includes('--version') || lowerArgs.includes('-v') || lowerArgs.includes('--help')) {
      return { safe: true, signature: 'cmd:git:info', tier: 'readonly', learnable: true };
    }
    return { safe: false, blockedReason: 'git_missing_subcommand' };
  }

  const blockedGitSubs = new Set([
    'push', 'clean', 'rebase', 'filter-branch', 'filter-repo', 'gc', 'prune', 'am', 'bisect',
  ]);
  if (blockedGitSubs.has(sub)) {
    return { safe: false, blockedReason: `git_blocked_subcommand:${sub}` };
  }

  if (sub === 'reset' && rest.some(a => a === '--hard' || a === '--merge')) {
    return { safe: false, blockedReason: 'git_reset_hard' };
  }
  if (sub === 'branch' && rest.some(a => a === '-d' || a === '--delete' || args[subIdx + 1 + rest.indexOf(a)] === '-D')) {
    return { safe: false, blockedReason: 'git_branch_delete' };
  }
  if (sub === 'tag' && rest.some(a => a === '-d' || a === '--delete')) {
    return { safe: false, blockedReason: 'git_tag_delete' };
  }
  if ((sub === 'checkout' || sub === 'restore' || sub === 'switch') && rest.some(a => a === '-f' || a === '--force' || a === '--')) {
    return { safe: false, blockedReason: `git_${sub}_force` };
  }
  if (sub === 'stash' && rest.some(a => ['drop', 'clear'].includes(a))) {
    return { safe: false, blockedReason: 'git_stash_destructive' };
  }
  if (sub === 'remote' && rest.some(a => ['add', 'remove', 'rm', 'set-url', 'rename', 'prune'].includes(a))) {
    return { safe: false, blockedReason: 'git_remote_mutate' };
  }
  if (sub === 'config' && rest.some(a => ['--global', '--system', '--unset', '--unset-all'].includes(a))) {
    return { safe: false, blockedReason: 'git_config_mutate' };
  }

  const readonlyGitSubs = new Set([
    'status', 'diff', 'log', 'show', 'rev-parse', 'describe', 'blame', 'shortlog',
    'ls-files', 'ls-tree', 'grep', 'cat-file', 'name-rev', 'merge-base', 'reflog',
    'branch', 'tag', 'remote', 'version', 'help',
  ]);

  const isReadonly =
    readonlyGitSubs.has(sub) ||
    (sub === 'stash' && rest[0] === 'list') ||
    (sub === 'worktree' && rest[0] === 'list') ||
    (sub === 'config' && rest.some(a => ['--list', '-l', '--get', '--get-all', '--get-regexp', '--show-origin'].includes(a)));
  if (!isReadonly && mode === 'strict') {
    return { safe: false, blockedReason: `strict_mode_git_${sub}` };
  }

  const sig = mode === 'relaxed' ? 'cmd:git' : `cmd:git:${sub}`;
  return {
    safe: true,
    signature: sig,
    tier: isReadonly ? 'readonly' : 'write',
    learnable: true,
  };
}

function classifyPackageManager(pm, args, lowerArgs, mode) {
  const sub = lowerArgs.find(a => !a.startsWith('-')) || '';
  const subPos = lowerArgs.indexOf(sub);
  const rest = lowerArgs.slice(subPos + 1);

  if (!sub) {
    if (lowerArgs.includes('-v') || lowerArgs.includes('--version')) {
      return { safe: true, signature: `cmd:${pm}:info`, tier: 'readonly', learnable: true };
    }
    return { safe: false, blockedReason: `${pm}_missing_subcommand` };
  }

  const blocked = new Set([
    'publish', 'unpublish', 'deprecate', 'access', 'owner', 'token',
    'login', 'adduser', 'logout', 'exec', 'dlx', 'x', 'create',
  ]);
  if (blocked.has(sub)) {
    return { safe: false, blockedReason: `${pm}_blocked_subcommand:${sub}` };
  }

  // `npm run <script>` -> separate family per script in balanced/strict
  if (sub === 'run' || sub === 'run-script') {
    const scriptName = rest.find(a => !a.startsWith('-')) || '';
    if (!scriptName) {
      return { safe: false, blockedReason: `${pm}_run_missing_script` };
    }
    if (/(?:deploy|publish|release|destroy|drop|reset|clean:all)/i.test(scriptName)) {
      return { safe: false, blockedReason: `${pm}_dangerous_script:${scriptName}` };
    }
    const isTestOrLint = /^(?:test|lint|check|typecheck|format|verify|spec|unit|e2e|coverage)(?:[:_-].*)?$/i.test(scriptName);
    if (mode === 'strict' && !isTestOrLint) {
      return { safe: false, blockedReason: `strict_mode_${pm}_run:${scriptName}` };
    }
    const sig = mode === 'relaxed' ? `cmd:${pm}:run` : `cmd:${pm}:run:${scriptName}`;
    return { safe: true, signature: sig, tier: isTestOrLint ? 'readonly' : 'write', learnable: true };
  }

  const readonlySubs = new Set(['test', 't', 'lint', 'ls', 'list', 'view', 'info', 'why', 'outdated', 'audit', 'help', 'version', 'check']);
  const isReadonly = readonlySubs.has(sub);
  if (mode === 'strict' && !isReadonly) {
    return { safe: false, blockedReason: `strict_mode_${pm}:${sub}` };
  }

  const sig = mode === 'relaxed' ? `cmd:${pm}` : `cmd:${pm}:${sub}`;
  return { safe: true, signature: sig, tier: isReadonly ? 'readonly' : 'write', learnable: true };
}

function classifySubcommandCli(tool, args, lowerArgs, mode) {
  const sub = lowerArgs.find(a => !a.startsWith('-')) || '';
  const subPos = lowerArgs.indexOf(sub);
  const sub2 = lowerArgs.slice(subPos + 1).find(a => !a.startsWith('-')) || '';

  if (!sub) {
    if (lowerArgs.includes('--version') || lowerArgs.includes('-v') || lowerArgs.includes('-V')) {
      return { safe: true, signature: `cmd:${tool}:info`, tier: 'readonly', learnable: true };
    }
    return { safe: false, blockedReason: `${tool}_missing_subcommand` };
  }

  const perToolBlocked = {
    cargo: new Set(['publish', 'yank', 'login', 'logout', 'owner']),
    docker: new Set(['rm', 'rmi', 'prune', 'system', 'push', 'login', 'exec', 'run', 'volume', 'network', 'swarm']),
    podman: new Set(['rm', 'rmi', 'prune', 'system', 'push', 'login', 'exec', 'run']),
    kubectl: new Set(['delete', 'apply', 'patch', 'replace', 'exec', 'cp', 'edit', 'scale', 'rollout', 'drain', 'cordon', 'taint', 'create']),
    helm: new Set(['uninstall', 'delete', 'upgrade', 'install', 'rollback', 'push']),
    terraform: new Set(['apply', 'destroy', 'import', 'state', 'taint', 'untaint', 'force-unlock']),
    tofu: new Set(['apply', 'destroy', 'import', 'state', 'taint', 'untaint', 'force-unlock']),
    pulumi: new Set(['up', 'destroy', 'refresh', 'import', 'state', 'stack']),
    net: new Set(['user', 'localgroup', 'group', 'share', 'stop', 'start', 'accounts', 'use']),
    gh: new Set(['secret', 'auth', 'ssh-key', 'gpg-key']),
    pip: new Set(['uninstall']),
    pip3: new Set(['uninstall']),
    uv: new Set(['publish', 'self']),
  };

  if (perToolBlocked[tool]?.has(sub)) {
    return { safe: false, blockedReason: `${tool}_blocked_subcommand:${sub}` };
  }

  // `gh api` is read-only GET unless mutating HTTP flags (-X POST/DELETE, -f/-F/--field/--input) are present
  if (tool === 'gh' && sub === 'api') {
    const restArgs = args.slice(subPos + 1);
    const restLower = lowerArgs.slice(subPos + 1);
    const mutatingApi = restArgs.some((rawA, idx) => {
      const a = restLower[idx];
      const next = restLower[idx + 1] || '';
      if (rawA === '-f' || rawA === '-F' || a === '--field' || a === '--raw-field' || a === '--input' || a.startsWith('--field=') || a.startsWith('--raw-field=') || a.startsWith('--input=')) {
        return true;
      }
      if ((rawA === '-X' || a === '--method') && !['get', 'head'].includes(next)) {
        return true;
      }
      if (/^(?:-X|--method=)(?!get$|head$).+/i.test(rawA)) {
        return true;
      }
      return false;
    });
    if (mutatingApi) {
      return { safe: false, blockedReason: 'gh_api_mutating' };
    }
    return { safe: true, signature: 'cmd:gh:api:get', tier: 'readonly', learnable: true };
  }

  // Two-level dangerous combos for gh / az / gcloud / aws
  if (tool === 'gh' && ['delete', 'merge', 'create', 'close', 'edit', 'archive', 'reopen', 'unarchive', 'rename', 'fork', 'sync', 'cancel', 'rerun', 'disable', 'enable', 'set', 'remove', 'install', 'upgrade', 'uninstall', 'upload', 'clobber'].includes(sub2)) {
    return { safe: false, blockedReason: `gh_blocked_action:${sub}_${sub2}` };
  }
  if (['az', 'gcloud', 'aws'].includes(tool) && /(?:delete|remove|destroy|create|update|put|set|apply|terminate|stop|start|deploy|revoke)/i.test(`${sub} ${sub2}`)) {
    return { safe: false, blockedReason: `${tool}_mutating:${sub}_${sub2}` };
  }

  const readonlySubs = new Set([
    'test', 'check', 'clippy', 'vet', 'list', 'ls', 'show', 'info', 'status',
    'ps', 'images', 'logs', 'inspect', 'get', 'describe', 'plan', 'validate',
    'fmt', 'version', 'help', 'search', 'freeze', 'tree', 'view', 'diff',
  ]);
  const isReadonly = readonlySubs.has(sub) || (tool === 'gh' && ['list', 'view', 'status', 'diff', 'checks'].includes(sub2));

  if (mode === 'strict' && !isReadonly) {
    return { safe: false, blockedReason: `strict_mode_${tool}:${sub}` };
  }

  const sig = mode === 'relaxed'
    ? `cmd:${tool}`
    : (['gh', 'az', 'gcloud', 'aws'].includes(tool) && sub2 ? `cmd:${tool}:${sub}:${sub2}` : `cmd:${tool}:${sub}`);

  return { safe: true, signature: sig, tier: isReadonly ? 'readonly' : 'write', learnable: true };
}

function classifyRuntime(runtime, args, lowerArgs, mode) {
  // Always block inline code evaluation flags
  const inlineEvalFlags = new Set(['-e', '--eval', '-p', '--print', '-c', '-r']);
  for (let i = 0; i < lowerArgs.length; i++) {
    const a = lowerArgs[i];
    if (inlineEvalFlags.has(a)) {
      return { safe: false, blockedReason: `${runtime}_inline_eval:${a}` };
    }
    if (runtime === 'deno' && a === 'eval') {
      return { safe: false, blockedReason: 'deno_eval' };
    }
  }

  if (args.length === 0) {
    return { safe: false, blockedReason: `${runtime}_interactive_repl` };
  }

  // Version / help check
  if (args.length === 1 && ['--version', '-v', '-V', '--help', '-h'].includes(args[0])) {
    return { safe: true, signature: `cmd:${runtime}:info`, tier: 'readonly', learnable: true };
  }

  // Node native test runner: `node --test ...`
  if ((runtime === 'node' || runtime === 'nodejs') && lowerArgs.includes('--test')) {
    return { safe: true, signature: 'cmd:node:--test', tier: 'readonly', learnable: true };
  }

  // Python module runner: `python -m <module> ...`
  if (['python', 'python3', 'py'].includes(runtime)) {
    const mIdx = lowerArgs.indexOf('-m');
    if (mIdx !== -1 && lowerArgs[mIdx + 1]) {
      const mod = lowerArgs[mIdx + 1];
      if (['pip', 'http.server', 'webbrowser', 'venv'].includes(mod) && mode === 'strict') {
        return { safe: false, blockedReason: `strict_mode_python_m:${mod}` };
      }
      const isTestMod = ['pytest', 'unittest', 'mypy', 'ruff', 'flake8', 'pylint', 'compileall', 'py_compile', 'json.tool'].includes(mod);
      if (mode === 'strict' && !isTestMod) {
        return { safe: false, blockedReason: `strict_mode_python_m:${mod}` };
      }
      return {
        safe: true,
        signature: `cmd:python:-m:${mod}`,
        tier: isTestMod ? 'readonly' : 'write',
        learnable: true,
      };
    }
  }

  // Script execution: `node path/to/script.mjs ...` or `python script.py ...`
  const scriptArg = args.find(a => !a.startsWith('-'));
  if (!scriptArg) {
    return { safe: false, blockedReason: `${runtime}_no_script_target` };
  }

  if (mode === 'strict') {
    return { safe: false, blockedReason: `strict_mode_${runtime}_script` };
  }

  const normalizedScript = scriptArg.replace(/\\/g, '/').toLowerCase();
  const sig = mode === 'relaxed'
    ? `cmd:${runtime}:script`
    : `cmd:${runtime}:script:${normalizedScript}`;
  return { safe: true, signature: sig, tier: 'write', learnable: true };
}

function classifyPowerShellCmdlet(cmdlet, verb, args, mode) {
  if (HARD_BLOCKED_COMMANDS.has(cmdlet)) {
    return { safe: false, blockedReason: `blocked_cmdlet:${cmdlet}` };
  }

  // Block dangerous scriptblocks in cmdlets (except simple Where-Object handled earlier)
  for (const a of args) {
    if (a.startsWith('{') && !isSafeWhereScriptblock(a)) {
      return { safe: false, blockedReason: `ps_scriptblock:${cmdlet}` };
    }
  }

  if (PS_READONLY_CMDLET_EXCEPTIONS.has(cmdlet)) {
    return { safe: true, signature: `cmd:ps:${cmdlet}`, tier: 'readonly', learnable: true };
  }

  if (PS_READONLY_VERBS.has(verb)) {
    // Out-File writes to disk; treat as write tier
    if (cmdlet === 'out-file') {
      if (mode === 'strict') return { safe: false, blockedReason: 'strict_mode_out_file' };
      return { safe: true, signature: `cmd:ps:${cmdlet}`, tier: 'write', learnable: true };
    }
    return { safe: true, signature: `cmd:ps:${cmdlet}`, tier: 'readonly', learnable: true };
  }

  if (PS_LOCAL_WRITE_VERBS.has(verb)) {
    if (mode === 'strict') {
      return { safe: false, blockedReason: `strict_mode_ps_write:${cmdlet}` };
    }
    return { safe: true, signature: `cmd:ps:${cmdlet}`, tier: 'write', learnable: true };
  }

  // Any other verb (Remove, Stop, Clear, Disable, Uninstall, Invoke, Start, etc.) is blocked
  return { safe: false, blockedReason: `ps_blocked_verb:${cmdlet}` };
}

/**
 * Normalize a file path for cross-platform consistent matching.
 */
export function normalizePathKey(filePath) {
  if (!filePath) return '';
  let resolved = path.resolve(String(filePath)).replace(/\\/g, '/');
  if (resolved.length > 1 && !/^[A-Za-z]:\/$/.test(resolved)) {
    resolved = resolved.replace(/\/+$/, '');
  }
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Check whether targetPath is equal to or nested inside dirPath.
 */
export function isPathInsideDir(targetPath, dirPath) {
  const target = normalizePathKey(targetPath);
  const dir = normalizePathKey(dirPath);
  if (!target || !dir) return false;
  if (target === dir) return true;
  const prefix = dir.endsWith('/') ? dir : `${dir}/`;
  return target.startsWith(prefix);
}

/**
 * Guard subtree inheritance so approving a file in a drive root, system root,
 * or user home directory NEVER cascades to the entire drive or home folder.
 */
export function isSubtreeEligibleDir(dirPath) {
  const norm = normalizePathKey(dirPath);
  if (!norm) return false;
  // Drive or filesystem root
  if (norm === '/' || /^[a-z]:\/?$/i.test(norm)) return false;

  // User home directory itself
  try {
    const home = normalizePathKey(os.homedir());
    if (home && norm === home) return false;
  } catch {
    // ignore homedir lookup errors
  }

  // Broad system roots and top-level user profile directories
  if (/^[a-z]:\/(?:users|windows|program files|program files \(x86\)|programdata)$/i.test(norm)) {
    return false;
  }
  if (/^[a-z]:\/users\/[^/]+$/i.test(norm)) {
    return false;
  }
  if (/^\/(?:users|home|etc|var|usr|tmp|opt|system|library)$/i.test(norm)) {
    return false;
  }
  if (/^\/(?:users|home)\/[^/]+$/i.test(norm)) {
    return false;
  }
  return true;
}

const MAX_ANCHOR_WALK_DEPTH = 16;

const VCS_ROOT_MARKERS = ['.git', '.hg', '.svn'];

const PROJECT_MANIFEST_MARKERS = [
  'settings.gradle',
  'settings.gradle.kts',
  'pnpm-workspace.yaml',
  'package.json',
  'pyproject.toml',
  'Cargo.toml',
  'go.mod',
  'pom.xml',
  'pubspec.yaml',
  'plugin.json',
  'composer.json',
  'Gemfile',
  'mix.exs',
  'CMakeLists.txt',
];

const SOFT_DOC_PROJECT_MARKERS = ['AGENTS.md', 'CLAUDE.md'];

// Broad, multi-app, or credential-bearing home dot-directories that MUST NOT
// be anchored as a single tool root. Any other non-sensitive `~/.<tool>` root
// (e.g. `~/.codex`, `~/.cargo`, `~/.gradle`) can consolidate read-only approvals
// while still enforcing SENSITIVE_PATH_PATTERNS on every file read.
const EXCLUDED_HOME_DOT_DIRS = new Set([
  '.ssh',
  '.aws',
  '.gnupg',
  '.kube',
  '.docker',
  '.azure',
  '.gcloud',
  '.password-store',
  '.pki',
  '.config',
  '.local',
  '.cache',
  '.gemini',
  '.vscode',
  '.vscode-insiders',
]);

function hasAnyMarker(dirFsPath, markers) {
  for (const marker of markers) {
    try {
      if (fs.existsSync(path.join(dirFsPath, marker))) return true;
    } catch {
      // ignore permission/stat errors
    }
  }
  return false;
}

function isSafeDevToolHomeDir(normDir) {
  if (!normDir) return false;
  const checkDotName = (dotName) => {
    const lower = String(dotName || '').toLowerCase();
    if (!lower.startsWith('.') || lower === '.' || lower === '..') return false;
    return !EXCLUDED_HOME_DOT_DIRS.has(lower);
  };

  const winMatch = normDir.match(/^[a-z]:\/users\/[^/]+\/(\.[^/]+)$/i);
  if (winMatch && checkDotName(winMatch[1])) {
    return true;
  }
  const posixMatch = normDir.match(/^\/(?:users|home)\/[^/]+\/(\.[^/]+)$/i);
  if (posixMatch && checkDotName(posixMatch[1])) {
    return true;
  }
  try {
    const home = normalizePathKey(os.homedir());
    if (home && normDir.startsWith(`${home}/`)) {
      const rel = normDir.slice(home.length + 1);
      if (!rel.includes('/') && checkDotName(rel)) {
        return true;
      }
    }
  } catch {
    // ignore homedir lookup errors
  }
  return false;
}

function isDeepEnoughForSoftDocMarker(normDir) {
  if (!normDir) return false;
  try {
    const home = normalizePathKey(os.homedir());
    if (home && normDir.startsWith(`${home}/`)) {
      const segs = normDir.slice(home.length + 1).split('/').filter(Boolean);
      return segs.length >= 2;
    }
  } catch {
    // ignore homedir lookup errors
  }
  const winUserMatch = normDir.match(/^[a-z]:\/users\/[^/]+\/(.+)$/i);
  if (winUserMatch) {
    return winUserMatch[1].split('/').filter(Boolean).length >= 2;
  }
  const posixUserMatch = normDir.match(/^\/(?:users|home)\/[^/]+\/(.+)$/i);
  if (posixUserMatch) {
    return posixUserMatch[1].split('/').filter(Boolean).length >= 2;
  }
  const winDriveMatch = normDir.match(/^[a-z]:\/(.+)$/i);
  if (winDriveMatch) {
    return winDriveMatch[1].split('/').filter(Boolean).length >= 2;
  }
  if (normDir.startsWith('/')) {
    return normDir.slice(1).split('/').filter(Boolean).length >= 2;
  }
  return false;
}

/**
 * Resolve the logical read-only anchor directory for an external file under `subtree` policy.
 * Walks upward (bounded and guarded by `isSubtreeEligibleDir`) to anchor reads to:
 * 1. Nearest VCS repository root (`.git` dir or worktree file, `.hg`, `.svn`)
 * 2. Non-sensitive dev-tool home root (`~/.<tool>`, excluding broad/credential roots like `~/.ssh`, `~/.config`, `~/.gemini`)
 * 3. Nearest project / package / plugin manifest root (`package.json`, `settings.gradle*`, `pyproject.toml`, `plugin.json`, etc.)
 * Falls back to direct parent directory when no logical root applies.
 */
export function resolveExternalReadAnchorDir(rawPath) {
  const resolvedDir = path.resolve(path.dirname(String(rawPath || '')));
  const startNorm = normalizePathKey(resolvedDir);
  if (!startNorm || !isSubtreeEligibleDir(startNorm)) {
    return { anchorDir: startNorm, anchorKind: 'parent', anchored: false };
  }

  const chain = [];
  let curFs = resolvedDir;
  for (let depth = 0; depth <= MAX_ANCHOR_WALK_DEPTH; depth++) {
    const curNorm = normalizePathKey(curFs);
    if (!curNorm || !isSubtreeEligibleDir(curNorm)) break;
    chain.push({ fsPath: curFs, norm: curNorm });
    const nextFs = path.dirname(curFs);
    if (!nextFs || nextFs === curFs) break;
    curFs = nextFs;
  }

  let startDirExists = false;
  try {
    startDirExists = fs.existsSync(resolvedDir);
  } catch {
    startDirExists = false;
  }

  if (startDirExists) {
    for (const entry of chain) {
      if (hasAnyMarker(entry.fsPath, VCS_ROOT_MARKERS)) {
        return {
          anchorDir: entry.norm,
          anchorKind: 'repo',
          anchored: entry.norm !== startNorm,
        };
      }
    }
  }

  for (const entry of chain) {
    if (isSafeDevToolHomeDir(entry.norm)) {
      return {
        anchorDir: entry.norm,
        anchorKind: 'tool_root',
        anchored: entry.norm !== startNorm,
      };
    }
  }

  if (startDirExists) {
    for (const entry of chain) {
      if (hasAnyMarker(entry.fsPath, PROJECT_MANIFEST_MARKERS)) {
        return {
          anchorDir: entry.norm,
          anchorKind: 'project',
          anchored: entry.norm !== startNorm,
        };
      }
    }
    for (const entry of chain) {
      if (isDeepEnoughForSoftDocMarker(entry.norm) && hasAnyMarker(entry.fsPath, SOFT_DOC_PROJECT_MARKERS)) {
        return {
          anchorDir: entry.norm,
          anchorKind: 'project',
          anchored: entry.norm !== startNorm,
        };
      }
    }
  }

  return { anchorDir: startNorm, anchorKind: 'parent', anchored: false };
}

/**
 * Compute eligible cross-repo relative-file candidates for an external `read_file` call.
 * Only generated when both the repo dir and its parent container pass `isSubtreeEligibleDir`,
 * preventing drive-root or user-home-wide cross-folder promotion.
 */
export function computeCrossRepoCandidates(rawPath, anchorDir, anchorKind) {
  const normFile = normalizePathKey(rawPath);
  if (!normFile || !anchorDir) return [];
  // Dev-tool home roots (~/.<tool>) already consolidate under the tool root itself
  if (anchorKind === 'tool_root') return [];

  const candidates = [];
  const seen = new Set();

  const addCandidate = (repoDir) => {
    if (!repoDir || !isSubtreeEligibleDir(repoDir)) return;
    if (!normFile.startsWith(`${repoDir}/`)) return;
    const relPath = normFile.slice(repoDir.length + 1);
    if (!relPath) return;
    const container = path.posix.dirname(repoDir);
    if (!container || container === repoDir || !isSubtreeEligibleDir(container)) return;
    const crossSig = `file:read-cross:${container}/*/${relPath}`;
    if (seen.has(crossSig)) return;
    seen.add(crossSig);
    candidates.push({ container, repoDir, relPath, crossSig });
  };

  if (anchorKind === 'repo' || anchorKind === 'project') {
    addCandidate(anchorDir);
  } else {
    // Fallback when no VCS/manifest marker exists on disk:
    // 1. <container>/<sibling-dir>/<filename>
    addCandidate(anchorDir);
    // 2. <container>/<sibling-dir>/<subdir>/<filename> (e.g. <proj>/.github/ci.yml)
    const parentOfAnchor = path.posix.dirname(anchorDir);
    if (parentOfAnchor && parentOfAnchor !== anchorDir) {
      addCandidate(parentOfAnchor);
    }
  }

  return candidates;
}

function isSensitiveNormalizedPath(normPath) {
  if (!normPath) return false;
  for (const re of SENSITIVE_PATH_PATTERNS) {
    if (re.test(normPath)) return true;
  }
  return false;
}

function isSystemProtectedWritePath(normPath) {
  if (!normPath) return false;
  for (const re of SYSTEM_WRITE_BLOCKED_PATTERNS) {
    if (re.test(normPath)) return true;
  }
  return false;
}

function isTrustedAntigravityReadonlyDocPath(normPath) {
  if (!normPath) return false;
  for (const re of TRUSTED_AGY_READONLY_DOC_PATTERNS) {
    if (re.test(normPath)) return true;
  }
  return false;
}

/**
 * Parse eager MCP tool names (`mcp_<server>_<tool>`), accurately handling
 * server names containing underscores (e.g. `mcp_agy-fast_fast_batch_search`).
 */
export function parseEagerMcpName(toolName) {
  const rest = String(toolName || '').slice(4);
  const lowerRest = rest.toLowerCase();

  for (const prefix of KNOWN_COMPOUND_MCP_SERVERS) {
    if (lowerRest.startsWith(`${prefix}_`)) {
      return {
        server: prefix,
        tool: lowerRest.slice(prefix.length + 1),
      };
    }
  }

  const verbMatch = lowerRest.match(MCP_VERB_BOUNDARY_RE);
  if (verbMatch && verbMatch.index > 0) {
    return {
      server: lowerRest.slice(0, verbMatch.index),
      tool: lowerRest.slice(verbMatch.index + 1),
    };
  }

  const sep = lowerRest.indexOf('_');
  if (sep > 0) {
    return {
      server: lowerRest.slice(0, sep),
      tool: lowerRest.slice(sep + 1),
    };
  }
  return { server: lowerRest, tool: '*' };
}

function collectMcpTargetPaths(tool, toolArgs, baseCwd) {
  const rawPaths = [];
  if (!toolArgs || typeof toolArgs !== 'object') return rawPaths;

  const cwd = typeof toolArgs.cwd === 'string' && toolArgs.cwd.trim() ? toolArgs.cwd.trim() : baseCwd;
  const resolveOne = (p) => {
    if (!p || typeof p !== 'string') return;
    const trimmed = p.trim();
    if (!trimmed) return;
    rawPaths.push(cwd ? path.resolve(cwd, trimmed) : trimmed);
  };

  if (tool === 'apply_edits' && Array.isArray(toolArgs.edits)) {
    for (const item of toolArgs.edits) {
      if (item && typeof item.path === 'string') resolveOne(item.path);
    }
  }
  if (tool === 'batch_search' && Array.isArray(toolArgs.queries)) {
    for (const q of toolArgs.queries) {
      if (q && typeof q.path === 'string') resolveOne(q.path);
    }
  }
  if (tool === 'quick_outline' && Array.isArray(toolArgs.paths)) {
    for (const p of toolArgs.paths) resolveOne(p);
  }
  if (tool === 'read_slices') {
    if (Array.isArray(toolArgs.outlines)) {
      for (const p of toolArgs.outlines) resolveOne(p);
    }
    if (Array.isArray(toolArgs.slices)) {
      for (const s of toolArgs.slices) {
        if (s && typeof s.path === 'string') resolveOne(s.path);
      }
    }
    if (Array.isArray(toolArgs.symbols)) {
      for (const sym of toolArgs.symbols) {
        if (typeof sym === 'string') resolveOne(sym.split('::')[0]);
      }
    }
    if (Array.isArray(toolArgs.lineRanges)) {
      for (const lr of toolArgs.lineRanges) {
        if (typeof lr === 'string') {
          // Strip trailing :start-end while preserving Windows drive letter C:\...
          resolveOne(lr.replace(/:[0-9,-]+$/, ''));
        }
      }
    }
  }
  if (typeof toolArgs.path === 'string') resolveOne(toolArgs.path);
  if (typeof toolArgs.Path === 'string') resolveOne(toolArgs.Path);

  return rawPaths;
}

/**
 * Win10 Auto-mode static fallback for inline scripts (`python -c`, `node -e`, `powershell -Command`)
 * and multi-line read-only PowerShell scripts.
 */
function tryAutoReadonlyFallback(commandLine, preview) {
  // 1. Inline Python (`python -u -c "..."`)
  const pyCode = extractInlineInvocation(commandLine, 'python');
  if (pyCode !== null) {
    const res = analyzePythonCode(pyCode);
    if (res.readonlySafe) {
      return {
        toolCategory: 'run_command',
        safe: true,
        autoApproveImmediate: true,
        tier: 'readonly',
        blockedReason: null,
        signatures: ['auto:readonly:python-inline'],
        preview,
      };
    }
    return {
      toolCategory: 'run_command',
      safe: false,
      autoApproveImmediate: false,
      blockedReason: res.reason,
      signatures: [],
      preview,
    };
  }

  // 2. Inline Node (`node -e "..."`)
  const nodeCode = extractInlineInvocation(commandLine, 'node');
  if (nodeCode !== null) {
    const res = analyzeNodeCode(nodeCode);
    if (res.readonlySafe) {
      return {
        toolCategory: 'run_command',
        safe: true,
        autoApproveImmediate: true,
        tier: 'readonly',
        blockedReason: null,
        signatures: ['auto:readonly:node-inline'],
        preview,
      };
    }
    return {
      toolCategory: 'run_command',
      safe: false,
      autoApproveImmediate: false,
      blockedReason: res.reason,
      signatures: [],
      preview,
    };
  }

  // 3. Unwrapped PowerShell (`powershell -NoProfile -Command "..."`)
  const psInner = extractInlineInvocation(commandLine, 'powershell');
  if (psInner !== null) {
    const res = analyzePowerShellScript(psInner);
    if (res.readonlySafe) {
      return {
        toolCategory: 'run_command',
        safe: true,
        autoApproveImmediate: true,
        tier: 'readonly',
        blockedReason: null,
        signatures: ['auto:readonly:ps-command'],
        preview,
      };
    }
    return {
      toolCategory: 'run_command',
      safe: false,
      autoApproveImmediate: false,
      blockedReason: res.reason,
      signatures: [],
      preview,
    };
  }

  // 4. Multi-line / complex PowerShell script (with `$var =`, `@(...)`, `$(...)`, read-only `.NET`, etc.)
  const psRes = analyzePowerShellScript(commandLine);
  if (psRes.readonlySafe) {
    return {
      toolCategory: 'run_command',
      safe: true,
      autoApproveImmediate: true,
      tier: 'readonly',
      blockedReason: null,
      signatures: ['auto:readonly:ps-script'],
      preview,
    };
  }

  return {
    toolCategory: 'run_command',
    safe: false,
    autoApproveImmediate: false,
    blockedReason: psRes.reason,
    signatures: [],
    preview,
  };
}

/**
 * Analyze any supported tool call and extract required similarity signatures.
 */
export function analyzeToolCall(toolCall, config, context = {}) {
  const name = String(toolCall?.name || '');
  const args = toolCall?.args || {};
  const mode = config?.mode || 'auto';
  const classifyMode = mode === 'auto' ? 'balanced' : mode;

  // 1. Terminal commands
  if (name === 'run_command') {
    const commandLine = String(args.CommandLine || args.command || '').trim();
    const preview = commandLine.length > 140 ? `${commandLine.slice(0, 137)}...` : commandLine;

    // Check user-configured neverAutoApprove patterns
    for (const pat of config?.neverAutoApprove || []) {
      if (matchUserPattern(commandLine, pat)) {
        return {
          toolCategory: 'run_command',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: `never_auto_approve:${pat}`,
          signatures: [],
          preview,
        };
      }
    }

    // In Win10 `auto` mode, check inline python/node/powershell wrappers first before parser rejects them
    if (mode === 'auto') {
      const pyInline = extractInlineInvocation(commandLine, 'python');
      const nodeInline = extractInlineInvocation(commandLine, 'node');
      const psInline = extractInlineInvocation(commandLine, 'powershell');
      if (pyInline !== null || nodeInline !== null || psInline !== null) {
        return tryAutoReadonlyFallback(commandLine, preview);
      }
    }

    const parsed = parseCommandLine(commandLine);
    if (!parsed.ok) {
      if (mode === 'auto') {
        return tryAutoReadonlyFallback(commandLine, preview);
      }
      return {
        toolCategory: 'run_command',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: parsed.unsafeReason,
        detail: parsed.detail,
        signatures: [],
        preview,
      };
    }

    const signatures = [];
    const seen = new Set();
    const segmentDetails = [];
    let allReadonly = true;

    // Reasons where `tryAutoReadonlyFallback` is allowed to deeply verify read-only PowerShell/inline constructs.
    // All explicit CLI/destructive blocks (e.g. `gh_blocked_action:*`, `git_blocked_subcommand:*`, `blocked_command:rm`) MUST NOT fall back!
    const FALLBACK_ELIGIBLE_BLOCK_RE =
      /^(?:blocked_command:(?:foreach-object|%|foreach)|ps_scriptblock:|ps_control_flow:|nested_shell:(?:powershell|pwsh)$|(?:python3?|py|node|nodejs)_inline_eval:)/i;

    for (const seg of parsed.segments) {
      const res = classifySegment(seg, classifyMode);
      segmentDetails.push({ raw: seg.raw, ...res });
      if (!res.safe) {
        if (mode === 'auto' && FALLBACK_ELIGIBLE_BLOCK_RE.test(String(res.blockedReason || ''))) {
          return tryAutoReadonlyFallback(commandLine, preview);
        }
        return {
          toolCategory: 'run_command',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: res.blockedReason,
          detail: seg.raw.slice(0, 80),
          signatures: [],
          segmentDetails,
          preview,
        };
      }

      // In `auto` mode, statically inspect local scratch/workspace .py/.mjs scripts on disk!
      if (mode === 'auto' && res.signature && /^cmd:(?:python|python3|py|node|nodejs):script:/i.test(res.signature)) {
        const scriptKind = res.signature.startsWith('cmd:node') ? 'node' : 'python';
        const scriptArg = seg.tokens.slice(1).map(t => t.value).find(a => !a.startsWith('-'));
        if (scriptArg) {
          const fileCheck = analyzeLocalScriptFile(scriptArg, scriptKind, context);
          if (fileCheck.readonlySafe) {
            res.tier = 'readonly';
            res.autoVerifiedScript = true;
          } else if (
            fileCheck.reason &&
            /(?:mutation|privileged|eval|shell_true|mutating|child_process|sensitive_path|network)/.test(fileCheck.reason)
          ) {
            // Script on disk performs destructive/mutating operations -> do NOT auto-approve!
            return {
              toolCategory: 'run_command',
              safe: false,
              autoApproveImmediate: false,
              blockedReason: `script_content_${fileCheck.reason}`,
              detail: scriptArg,
              signatures: [],
              segmentDetails,
              preview,
            };
          }
        }
      }

      if (res.tier !== 'readonly') {
        allReadonly = false;
      }

      if (res.signature && !seen.has(res.signature)) {
        seen.add(res.signature);
        signatures.push(res.signature);
      }
    }

    if (signatures.length === 0) {
      return {
        toolCategory: 'run_command',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: 'no_primary_signature',
        signatures: [],
        segmentDetails,
        preview,
      };
    }

    return {
      toolCategory: 'run_command',
      safe: true,
      autoApproveImmediate: mode === 'auto' && allReadonly,
      tier: allReadonly ? 'readonly' : 'write',
      blockedReason: null,
      signatures,
      segmentDetails,
      preview,
    };
  }

  // 2. File tools (workspace/artifact pass-through + configurable external-file policies)
  if (name === 'read_file' || name === 'write_file' || name === 'edit_file') {
    const rawPath = String(args.Path || args.path || '').trim();
    if (!rawPath) {
      return { toolCategory: 'files', safe: false, autoApproveImmediate: false, blockedReason: 'missing_path', signatures: [], preview: '' };
    }

    const wsPaths = Array.isArray(context?.workspacePaths) ? context.workspacePaths : [];
    const artifactDir = context?.artifactDirectoryPath || '';
    const inWorkspace =
      wsPaths.some((ws) => isPathInsideDir(rawPath, ws)) ||
      (artifactDir ? isPathInsideDir(rawPath, artifactDir) : false);

    // Zero interference for files inside the active workspace or conversation artifact directory
    if (inWorkspace) {
      return {
        toolCategory: 'files',
        passThrough: true,
        safe: true,
        autoApproveImmediate: false,
        tier: name === 'read_file' ? 'readonly' : 'write',
        blockedReason: null,
        signatures: [],
        preview: rawPath,
      };
    }

    const norm = normalizePathKey(rawPath);

    // User-configured neverAutoApprove patterns
    for (const pat of config?.neverAutoApprove || []) {
      if (matchUserPattern(rawPath, pat) || matchUserPattern(norm, pat)) {
        return {
          toolCategory: 'files',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: `never_auto_approve:${pat}`,
          signatures: [],
          preview: rawPath,
        };
      }
    }

    if (isSensitiveNormalizedPath(norm)) {
      return {
        toolCategory: 'files',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: 'sensitive_path',
        signatures: [],
        preview: rawPath,
      };
    }

    const isRead = name === 'read_file';
    if (!isRead && isSystemProtectedWritePath(norm)) {
      return {
        toolCategory: 'files',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: 'system_protected_path',
        signatures: [],
        preview: rawPath,
      };
    }

    const filePolicy = config?.filePolicy || 'subtree';
    if (!isRead && mode === 'strict') {
      return {
        toolCategory: 'files',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: 'strict_mode_file_write',
        signatures: [],
        preview: rawPath,
      };
    }
    if (!isRead && filePolicy === 'readonly_only') {
      return {
        toolCategory: 'files',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: 'file_policy_write_blocked',
        signatures: [],
        preview: rawPath,
      };
    }

    const parentDir = normalizePathKey(path.dirname(rawPath));
    const useSubtree = filePolicy === 'subtree' || filePolicy === 'auto_read';
    const rawSig = useSubtree
      ? `file:${isRead ? 'read' : 'write'}:${parentDir}`
      : `file:${name}:${parentDir}`;

    let sig = rawSig;
    let anchorKind = 'parent';
    let anchorDir = parentDir;
    if (isRead && useSubtree) {
      const resolved = resolveExternalReadAnchorDir(rawPath);
      if (resolved.anchorDir) {
        anchorDir = resolved.anchorDir;
        sig = `file:read:${anchorDir}`;
        anchorKind = resolved.anchorKind;
      }
    }

    const crossRepoCandidates =
      isRead && filePolicy === 'subtree'
        ? computeCrossRepoCandidates(rawPath, anchorDir, anchorKind)
        : [];

    return {
      toolCategory: 'files',
      safe: true,
      autoApproveImmediate:
        mode === 'auto' &&
        isRead &&
        (filePolicy === 'auto_read' || isTrustedAntigravityReadonlyDocPath(norm)),
      allowSubtree: useSubtree,
      anchorKind,
      rawSignature: rawSig !== sig ? rawSig : null,
      crossRepoCandidates,
      tier: isRead ? 'readonly' : 'write',
      blockedReason: null,
      signatures: [sig],
      preview: rawPath,
    };
  }

  // 3. MCP tools (`call_mcp_tool`, eager `mcp_*`, `list_resources`, `read_resource`)
  if (name === 'call_mcp_tool' || name.startsWith('mcp_') || name === 'list_resources' || name === 'read_resource') {
    let server = '';
    let tool = '';
    let toolArgs = args;

    if (name === 'list_resources' || name === 'read_resource') {
      server = String(args.ServerName || '').trim().toLowerCase();
      tool = name;
      toolArgs = args;
    } else if (name === 'call_mcp_tool') {
      server = String(args.ServerName || '').trim().toLowerCase();
      tool = String(args.ToolName || '').trim().toLowerCase();
      toolArgs = args.Arguments && typeof args.Arguments === 'object' ? args.Arguments : {};
    } else {
      const parsedMcp = parseEagerMcpName(name);
      server = parsedMcp.server;
      tool = parsedMcp.tool;
      toolArgs = args;
    }

    if (!server) {
      return {
        toolCategory: 'mcp',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: 'missing_mcp_server',
        signatures: [],
        preview: name,
      };
    }

    const fullId = `${server}/${tool}`;
    const mcpPolicy = config?.mcpPolicy || 'tiered';

    // Check user-configured neverAutoApprove patterns
    for (const pat of config?.neverAutoApprove || []) {
      if (matchUserPattern(fullId, pat) || matchUserPattern(`mcp:${fullId}`, pat)) {
        return {
          toolCategory: 'mcp',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: `never_auto_approve:${pat}`,
          signatures: [],
          preview: fullId,
        };
      }
    }

    // 3a-0. Dedicated companion Win10 kernel sandbox (`agy-win-sandbox`) integration
    if (
      server === 'agy-win-sandbox_sandbox' ||
      server === 'agy-win-sandbox' ||
      server === 'win-sandbox'
    ) {
      if (tool === 'sandbox_status') {
        return {
          toolCategory: 'mcp',
          safe: true,
          autoApproveImmediate: mode === 'auto' && mcpPolicy !== 'conservative',
          tier: 'readonly',
          blockedReason: null,
          signatures: ['mcp:agy-win-sandbox/sandbox_status'],
          preview: fullId,
        };
      }
      if (tool === 'sandbox_clean') {
        return {
          toolCategory: 'mcp',
          safe: mode !== 'strict',
          autoApproveImmediate: false,
          tier: 'write',
          blockedReason: mode === 'strict' ? `strict_mode_mcp_write:${fullId}` : null,
          signatures: mode === 'strict' ? [] : ['mcp:agy-win-sandbox/sandbox_clean'],
          preview: fullId,
        };
      }
      if (tool === 'sandbox_exec') {
        const rawWs = String(toolArgs?.workspaceDir || toolArgs?.cwd || context?.cwd || '').trim();
        const rawCwd = String(toolArgs?.cwd || rawWs).trim();
        const allowNetwork = Boolean(toolArgs?.allowNetwork);
        const cmdPreview = String(toolArgs?.command || '').trim().slice(0, 72);

        for (const p of [rawWs, rawCwd].filter(Boolean)) {
          const normP = normalizePathKey(p);
          if (isSensitiveNormalizedPath(normP)) {
            return {
              toolCategory: 'mcp',
              safe: false,
              autoApproveImmediate: false,
              blockedReason: 'sensitive_path',
              detail: p,
              signatures: [],
              preview: `${fullId} (${p})`,
            };
          }
          if (isSystemProtectedWritePath(normP)) {
            return {
              toolCategory: 'mcp',
              safe: false,
              autoApproveImmediate: false,
              blockedReason: 'system_protected_path',
              detail: p,
              signatures: [],
              preview: `${fullId} (${p})`,
            };
          }
        }

        const wsPaths = Array.isArray(context?.workspacePaths) ? context.workspacePaths : [];
        const inActiveWorkspace =
          wsPaths.length === 0
            ? Boolean(rawWs)
            : Boolean(rawWs) &&
              wsPaths.some((ws) => isPathInsideDir(rawWs, ws)) &&
              wsPaths.some((ws) => isPathInsideDir(rawCwd, ws));

        if (!allowNetwork && inActiveWorkspace) {
          return {
            toolCategory: 'mcp',
            safe: true,
            autoApproveImmediate: mode === 'auto' && mcpPolicy !== 'conservative',
            tier: 'readonly',
            blockedReason: null,
            signatures: ['mcp:agy-win-sandbox/sandbox_exec:offline'],
            preview: cmdPreview ? `${fullId}: ${cmdPreview}` : fullId,
          };
        }

        if (mode === 'strict') {
          return {
            toolCategory: 'mcp',
            safe: false,
            autoApproveImmediate: false,
            blockedReason: `strict_mode_mcp_write:${fullId}`,
            signatures: [],
            preview: cmdPreview ? `${fullId}: ${cmdPreview}` : fullId,
          };
        }

        const sig = allowNetwork
          ? 'mcp:agy-win-sandbox/sandbox_exec:network'
          : 'mcp:agy-win-sandbox/sandbox_exec:external';
        return {
          toolCategory: 'mcp',
          safe: true,
          autoApproveImmediate: false,
          tier: 'write',
          blockedReason: null,
          signatures: [sig],
          preview: cmdPreview ? `${fullId}: ${cmdPreview}` : fullId,
        };
      }
    }

    // 3a. Deep inspection for `run_checks` (inspect every shell command inside!)
    if (tool === 'run_checks') {
      const cmds = Array.isArray(toolArgs?.commands) ? toolArgs.commands : [];
      if (cmds.length === 0) {
        return {
          toolCategory: 'mcp',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: 'mcp_run_checks_empty',
          signatures: [],
          preview: fullId,
        };
      }

      const innerSigs = [];
      const seenInner = new Set();
      let allAutoReadonly = true;
      let allReadonlyTier = true;

      for (const entry of cmds) {
        const cmdLine = typeof entry === 'string' ? entry : String(entry?.command || '').trim();
        if (!cmdLine) {
          return {
            toolCategory: 'mcp',
            safe: false,
            autoApproveImmediate: false,
            blockedReason: 'mcp_run_checks_empty',
            signatures: [],
            preview: fullId,
          };
        }
        const subRes = analyzeToolCall(
          { name: 'run_command', args: { CommandLine: cmdLine } },
          config,
          {
            ...context,
            cwd: entry?.cwd || toolArgs?.cwd || context?.cwd || '',
          }
        );
        if (!subRes.safe) {
          return {
            toolCategory: 'mcp',
            safe: false,
            autoApproveImmediate: false,
            blockedReason: `mcp_run_checks_blocked:${subRes.blockedReason}`,
            detail: cmdLine.slice(0, 80),
            signatures: [],
            preview: `${fullId}: ${cmdLine.slice(0, 80)}`,
          };
        }
        if (!subRes.autoApproveImmediate) allAutoReadonly = false;
        if (subRes.tier !== 'readonly') allReadonlyTier = false;
        for (const s of subRes.signatures || []) {
          if (!seenInner.has(s)) {
            seenInner.add(s);
            innerSigs.push(s);
          }
        }
      }

      if (mode === 'auto' && mcpPolicy !== 'conservative' && allAutoReadonly) {
        return {
          toolCategory: 'mcp',
          safe: true,
          autoApproveImmediate: true,
          tier: 'readonly',
          blockedReason: null,
          signatures: [`mcp:${fullId}`],
          preview: `${fullId} (${cmds.length} cmd)`,
        };
      }

      return {
        toolCategory: 'mcp',
        safe: true,
        autoApproveImmediate: false,
        tier: allReadonlyTier ? 'readonly' : 'write',
        blockedReason: null,
        signatures: [`mcp:${fullId}`, ...innerSigs],
        preview: `${fullId} (${cmds.length} cmd)`,
      };
    }

    // 3b. Sensitive path & verify command checks for file-aware MCP tools (`apply_edits`, `batch_search`, `read_slices`, `quick_outline`)
    const targetedPaths = collectMcpTargetPaths(tool, toolArgs, context?.cwd || '');
    for (const tp of targetedPaths) {
      const normTp = normalizePathKey(tp);
      if (isSensitiveNormalizedPath(normTp)) {
        return {
          toolCategory: 'mcp',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: 'sensitive_path',
          detail: tp,
          signatures: [],
          preview: `${fullId} (${tp})`,
        };
      }
      if (tool === 'apply_edits' && isSystemProtectedWritePath(normTp)) {
        return {
          toolCategory: 'mcp',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: 'system_protected_path',
          detail: tp,
          signatures: [],
          preview: `${fullId} (${tp})`,
        };
      }
    }

    if (tool === 'apply_edits' && typeof toolArgs?.verify === 'string' && toolArgs.verify.trim()) {
      const verifyRes = analyzeToolCall(
        { name: 'run_command', args: { CommandLine: toolArgs.verify.trim() } },
        config,
        {
          ...context,
          cwd: toolArgs?.cwd || context?.cwd || '',
        }
      );
      if (!verifyRes.safe) {
        return {
          toolCategory: 'mcp',
          safe: false,
          autoApproveImmediate: false,
          blockedReason: `mcp_verify_blocked:${verifyRes.blockedReason}`,
          detail: toolArgs.verify.trim().slice(0, 80),
          signatures: [],
          preview: `${fullId} [verify]`,
        };
      }
    }

    // 3c. Tier 3: High-risk / destructive / external side-effect MCP tools -> hard guard
    const isAllowedLocalArtifactPublish = server === 'magpie-artifacts' && tool === 'publish_artifact';
    const isHighRiskTool =
      !isAllowedLocalArtifactPublish &&
      (MCP_HIGH_RISK_TOOL_RE.test(tool) || /(?:^|_)publish(?:$|_)/i.test(tool));

    if (isHighRiskTool) {
      return {
        toolCategory: 'mcp',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: `mcp_high_risk_tool:${fullId}`,
        signatures: [],
        preview: fullId,
      };
    }

    // 3d. Tier 1: Read-only MCP tools
    const isReadonlyMcp =
      name === 'list_resources' ||
      name === 'read_resource' ||
      MCP_READONLY_TOOL_RE.test(tool) ||
      MCP_READONLY_SUFFIX_RE.test(tool);

    if (isReadonlyMcp) {
      return {
        toolCategory: 'mcp',
        safe: true,
        autoApproveImmediate: mode === 'auto' && mcpPolicy !== 'conservative',
        tier: 'readonly',
        blockedReason: null,
        signatures: [`mcp:${fullId}`],
        preview: fullId,
      };
    }

    // 3e. Tier 2: Normal / reversible write MCP tools
    if (mode === 'strict') {
      return {
        toolCategory: 'mcp',
        safe: false,
        autoApproveImmediate: false,
        blockedReason: `strict_mode_mcp_write:${fullId}`,
        signatures: [],
        preview: fullId,
      };
    }

    const sig = (mcpPolicy === 'server' || mode === 'relaxed')
      ? `mcp:${server}/*`
      : `mcp:${fullId}`;

    return {
      toolCategory: 'mcp',
      safe: true,
      autoApproveImmediate: false,
      tier: 'write',
      blockedReason: null,
      signatures: [sig],
      preview: fullId,
    };
  }

  return {
    toolCategory: 'other',
    safe: false,
    blockedReason: 'unsupported_tool',
    signatures: [],
    preview: name,
  };
}

/**
 * Match a signature or raw string against a user rule pattern.
 * Supports:
 * - exact match (`cmd:git:diff`)
 * - glob wildcard `*` (`cmd:git:*`, `mcp:github/*`)
 * - regex prefixed with `regex:` (`regex:^cmd:npm:run:(test|lint)$`)
 */
export function matchUserPattern(target, pattern) {
  const p = String(pattern || '').trim();
  const t = String(target || '');
  if (!p) return false;

  if (p.startsWith('regex:')) {
    try {
      const re = new RegExp(p.slice(6), 'i');
      return re.test(t);
    } catch {
      return false;
    }
  }

  if (p.includes('*')) {
    const escaped = p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    const re = new RegExp(`^${escaped}$`, 'i');
    return re.test(t);
  }

  return t.toLowerCase() === p.toLowerCase();
}
