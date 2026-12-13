/**
 * Similarity signature extractor and safety classifier for Antigravity tools.
 * Supports:
 * - run_command (strict / balanced / relaxed modes, PowerShell + POSIX + dev CLIs)
 * - read_file / write_file / edit_file (optional, grouped by parent directory with sensitive-path guard)
 * - call_mcp_tool / mcp_* (optional, grouped by server/tool or server/*)
 */

import path from 'node:path';
import { parseCommandLine } from './command_parser.mjs';
import {
  analyzeLocalScriptFile,
  analyzeNodeCode,
  analyzePowerShellScript,
  analyzePythonCode,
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
  /(?:^|\/)\.env(?:\.[^/]*)?$/i,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$/i,
  /(?:^|\/)\.gemini\/config\/config\.json$/i,
  /(?:^|\/)mcp_config\.json$/i,
  /^c:\/windows\/system32(?:\/|$)/i,
  /^\/etc\/(?:passwd|shadow|sudoers)(?:\/|$)/i,
];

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

  const isReadonly = readonlyGitSubs.has(sub) || (sub === 'stash' && rest[0] === 'list');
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
    gh: new Set(['secret', 'auth', 'ssh-key', 'gpg-key', 'api']),
    pip: new Set(['uninstall']),
    pip3: new Set(['uninstall']),
    uv: new Set(['publish', 'self']),
  };

  if (perToolBlocked[tool]?.has(sub)) {
    return { safe: false, blockedReason: `${tool}_blocked_subcommand:${sub}` };
  }

  // Two-level dangerous combos for gh / az / gcloud / aws
  if (tool === 'gh' && ['delete', 'merge', 'create', 'close', 'edit', 'archive'].includes(sub2)) {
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
  const resolved = path.resolve(String(filePath)).replace(/\\/g, '/');
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Extract quoted inline code argument after a flag (e.g. `python -u -c "..."`, `node -e "..."`, `powershell -NoProfile -Command "..."`).
 * Rejects trailing chained commands (`;`, `&&`, `||`, `|`) unless only harmless redirects follow.
 */
function extractInlineInvocation(commandLine, kind) {
  const s = String(commandLine || '').trim();
  let prefixRe;
  if (kind === 'python') {
    prefixRe = /^(?:python3?|py)(?:\.exe)?(?:\s+(?:-[uBEIOsS]|-W\s+\S+))*\s+-c\s+/i;
  } else if (kind === 'node') {
    prefixRe = /^(?:node|nodejs)(?:\.exe)?(?:\s+--?[A-Za-z0-9-]+)*\s+(?:-e|--eval|-p|--print)\s+/i;
  } else if (kind === 'powershell') {
    // Hard-reject encoded commands
    if (/(?:^|\s)-(?:e|ec|enc|encodedcommand)\b/i.test(s)) return null;
    prefixRe = /^(?:powershell|pwsh)(?:\.exe)?(?:\s+(?:-NoProfile|-NonInteractive|-NoLogo|-ExecutionPolicy\s+\S+|-WindowStyle\s+\S+))*\s+(?:-Command|-c)\s+/i;
  } else {
    return null;
  }

  const m = s.match(prefixRe);
  if (!m) return null;

  const rest = s.slice(m[0].length);
  const quote = rest[0];
  if (quote !== '"' && quote !== "'") return null;

  let code = '';
  let closedAt = -1;
  for (let i = 1; i < rest.length; i++) {
    const ch = rest[i];
    const next = rest[i + 1] || '';
    if (quote === '"' && (ch === '`' || ch === '\\') && (next === '"' || next === '\\' || next === '`' || next === '$')) {
      code += next;
      i++;
      continue;
    }
    if (quote === "'" && ch === "'" && next === "'") {
      code += "'";
      i++;
      continue;
    }
    if (ch === quote) {
      closedAt = i;
      break;
    }
    code += ch;
  }

  if (closedAt === -1) return null;
  const trailing = rest.slice(closedAt + 1).trim();
  // Allow empty trailing or harmless stderr/null redirects only
  if (trailing && !/^(?:[12*]?>&\s*[12]|[12*]?>\s*(?:\$null|\/dev\/null|nul))(?:\s+(?:[12*]?>&\s*[12]|[12*]?>\s*(?:\$null|\/dev\/null|nul)))*$/i.test(trailing)) {
    return null;
  }

  return code;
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

    for (const seg of parsed.segments) {
      const res = classifySegment(seg, classifyMode);
      segmentDetails.push({ raw: seg.raw, ...res });
      if (!res.safe) {
        if (mode === 'auto') {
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

  // 2. File tools (opt-in)
  if (name === 'read_file' || name === 'write_file' || name === 'edit_file') {
    const rawPath = String(args.Path || args.path || '').trim();
    if (!rawPath) {
      return { toolCategory: 'files', safe: false, blockedReason: 'missing_path', signatures: [], preview: '' };
    }
    const norm = normalizePathKey(rawPath);
    for (const re of SENSITIVE_PATH_PATTERNS) {
      if (re.test(norm)) {
        return {
          toolCategory: 'files',
          safe: false,
          blockedReason: 'sensitive_path',
          signatures: [],
          preview: rawPath,
        };
      }
    }
    if (mode === 'strict' && name !== 'read_file') {
      return {
        toolCategory: 'files',
        safe: false,
        blockedReason: 'strict_mode_file_write',
        signatures: [],
        preview: rawPath,
      };
    }
    const parentDir = normalizePathKey(path.dirname(rawPath));
    return {
      toolCategory: 'files',
      safe: true,
      blockedReason: null,
      signatures: [`file:${name}:${parentDir}`],
      preview: rawPath,
    };
  }

  // 3. MCP tools (opt-in)
  if (name === 'call_mcp_tool' || name.startsWith('mcp_')) {
    let server = '';
    let tool = '';
    if (name === 'call_mcp_tool') {
      server = String(args.ServerName || '').trim().toLowerCase();
      tool = String(args.ToolName || '').trim().toLowerCase();
    } else {
      const rest = name.slice(4);
      const sep = rest.indexOf('_');
      if (sep > 0) {
        server = rest.slice(0, sep).toLowerCase();
        tool = rest.slice(sep + 1).toLowerCase();
      } else {
        server = rest.toLowerCase();
        tool = '*';
      }
    }
    if (!server) {
      return { toolCategory: 'mcp', safe: false, blockedReason: 'missing_mcp_server', signatures: [], preview: name };
    }
    const sig = mode === 'relaxed' ? `mcp:${server}/*` : `mcp:${server}/${tool}`;
    return {
      toolCategory: 'mcp',
      safe: true,
      blockedReason: null,
      signatures: [sig],
      preview: `${server}/${tool}`,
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
