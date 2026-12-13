/**
 * Static read-only safety analyzer for Windows 10 Auto-like mode.
 * Verifies multi-line PowerShell scripts, inline `python -c` / `node -e`,
 * and local scratch/workspace scripts before allowing zero-click auto_approve.
 *
 * Principle: Fail CLOSED (return readonlySafe: false -> falls back to Antigravity's
 * normal approval prompt) whenever ANY mutating, destructive, dynamic-eval,
 * sensitive-path, or unrecognized side-effect pattern is present.
 */

import fs from 'node:fs';
import path from 'node:path';

const MAX_SCRIPT_FILE_BYTES = 64 * 1024;

const SENSITIVE_CONTENT_RE = [
  /\.ssh[\\/]/i,
  /\.aws[\\/]/i,
  /\.gnupg[\\/]/i,
  /\.kube[\\/]/i,
  /id_(?:rsa|dsa|ecdsa|ed25519)/i,
  /\.gemini[\\/]config[\\/]config\.json/i,
  /mcp_config\.json/i,
  /windows[\\/]system32/i,
  /\/etc\/(?:passwd|shadow|sudoers)/i,
];

function containsSensitivePath(text) {
  for (const re of SENSITIVE_CONTENT_RE) {
    if (re.test(text)) return true;
  }
  return false;
}

/**
 * Strip PowerShell `# ...` line comments and `<# ... #>` block comments
 * while preserving everything inside single or double quotes.
 */
export function stripPowerShellComments(input) {
  const s = String(input || '');
  let out = '';
  let inSingle = false;
  let inDouble = false;
  let inBlockComment = false;

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const next = s[i + 1] || '';

    if (inBlockComment) {
      if (ch === '#' && next === '>') {
        inBlockComment = false;
        out += ' ';
        i++;
      } else if (ch === '\n') {
        out += '\n';
      }
      continue;
    }

    if (inDouble && ch === '`' && next) {
      out += ch + next;
      i++;
      continue;
    }
    if (inDouble && ch === '\\' && (next === '"' || next === '\\' || next === '$')) {
      out += ch + next;
      i++;
      continue;
    }
    if (!inDouble && ch === "'") {
      if (inSingle && next === "'") {
        out += "''";
        i++;
        continue;
      }
      inSingle = !inSingle;
      out += ch;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      out += ch;
      continue;
    }

    if (!inSingle && !inDouble) {
      if (ch === '<' && next === '#') {
        inBlockComment = true;
        i++;
        continue;
      }
      if (ch === '#') {
        // Skip until newline
        while (i < s.length && s[i] !== '\n') i++;
        if (i < s.length && s[i] === '\n') out += '\n';
        continue;
      }
    }

    out += ch;
  }
  return out;
}

/**
 * Strip quoted string contents (replacing with empty quotes) so keyword scans
 * do not false-positive on display labels like `Write-Output "Delete count: 0"`,
 * while keeping unquoted code and PowerShell `$(...)` inside double quotes inspectable!
 */
function maskNonExecutableStringsPS(code) {
  let out = '';
  let inSingle = false;
  let inDouble = false;
  let subExprDepth = 0;

  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    const next = code[i + 1] || '';

    if (inDouble && subExprDepth === 0 && ch === '`' && next) {
      i++;
      continue;
    }
    if (!inDouble && ch === "'") {
      if (inSingle && next === "'") {
        i++;
        continue;
      }
      inSingle = !inSingle;
      out += "'";
      continue;
    }
    if (!inSingle && ch === '"' && subExprDepth === 0) {
      inDouble = !inDouble;
      out += '"';
      continue;
    }

    if (inSingle) {
      continue;
    }

    if (inDouble) {
      if (ch === '$' && next === '(') {
        subExprDepth++;
        out += ' $(';
        i++;
        continue;
      }
      if (subExprDepth > 0) {
        if (ch === '(') subExprDepth++;
        else if (ch === ')') subExprDepth--;
        out += ch;
      }
      continue;
    }

    out += ch;
  }
  return out;
}

// Strict allowlist of safe read-only .NET static methods in PowerShell
const SAFE_DOTNET_STATIC_METHODS = new Set([
  'getenvironmentvariable',
  'getenvironmentvariables',
  'exists',
  'getfiles',
  'getdirectories',
  'getfilesystementries',
  'readalltext',
  'readalllines',
  'combine',
  'getfilename',
  'getfilenamewithoutextension',
  'getdirectoryname',
  'getextension',
  'getfullpath',
  'getrelativepath',
  'ispathrooted',
  'isnullorempty',
  'isnullorwhitespace',
  'format',
  'join',
  'compare',
  'equals',
  'now',
  'utcnow',
  'today',
  'fromfiletime',
  'fromfiletimeutc',
  'parse',
  'tryparse',
  'round',
  'floor',
  'ceiling',
  'max',
  'min',
  'abs',
  'utf8',
  'ascii',
  'unicode',
  'default',
  'getbytes',
  'getstring',
  'tobase64string',
  'frombase64string',
  'escape',
  'unescape',
  'ismatch',
  'matches',
  'match',
  'newguid',
  'getcurrent',
  'machinename',
  'username',
  'osversion',
  'currentdirectory',
  'newline',
  'tickcount',
  'tickcount64',
]);

// Any PowerShell verb or full cmdlet that mutates disk, OS, registry, processes, or security
const PS_MUTATING_CMDLET_RE = /\b(?:(?:Remove|Del|Clear|Set|New|Add|Copy|Move|Rename|Stop|Restart|Start|Kill|Invoke|Uninstall|Install|Disable|Enable|Register|Unregister|Export|Import|Update|Reset|Revoke|Grant|Lock|Unlock|Mount|Dismount|Publish|Push|Save|Send|Submit)-[A-Za-z][A-Za-z0-9]*|Out-File|Tee-Object|Compress-Archive|Expand-Archive|Write-EventLog)\b/gi;

// Exceptions to PS_MUTATING_CMDLET_RE that are strictly safe read-only / session-local navigation
const PS_SAFE_CMDLET_EXCEPTIONS = new Set([
  'start-sleep',
  'set-location',
  'push-location',
  'pop-location',
  'invoke-restmethod',
  'invoke-webrequest',
]);

// Known string-returning PowerShell properties/methods where `.Replace(...)` is strictly `String.Replace`
const PS_SAFE_STRING_RECEIVER_RE =
  /(?:['"]|\.(?:FullName|Name|BaseName|DirectoryName|Extension|Path|PSPath|Value|Text|Content|Line|Message|Key|Id|Url|Uri|Host|CommandLine)|\.(?:ToString|Trim|TrimStart|TrimEnd|ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|Substring|Replace|Normalize|PadLeft|PadRight)\s*\([^()]*\))$/i;

function isSafeStringReplaceCall(masked, matchIndex) {
  const before = masked.slice(0, matchIndex).trimEnd();
  return PS_SAFE_STRING_RECEIVER_RE.test(before);
}

// Bare mutating / destructive commands or aliases in PowerShell scripts
const PS_BLOCKED_BARE_COMMANDS_RE = /(?:^|[\s;|&({])(?:rm|ri|del|erase|rd|rmdir|clc|mv|move|cp|copy|ren|ni|md|mkdir|iex|icm|saps|spps|sc|scb|reg|regedit|icacls|takeown|cacls|attrib|chmod|chown|sudo|runas|taskkill|kill|shutdown|format|diskpart|bcdedit|schtasks|vssadmin|wbadmin|cipher|netsh|msiexec|wmic|ssh|scp|sftp|ftp|rsync|cmd|powershell|pwsh|bash|sh|wsl|npx|pnpx|bunx)(?=$|[\s;|&)}])/i;

// Mutating subcommands for common CLIs if invoked inside a PS script
const PS_MUTATING_CLI_RE = /\b(?:git\s+(?:-c\b|push|reset|clean|rebase|commit|add|checkout|restore|merge|cherry-pick|pull|stash\s+(?:drop|clear|pop|apply)|branch\s+-[dD]|tag\s+-d|config\s+--(?:global|system)|remote\s+(?:add|remove|rm|set-url))|(?:npm|pnpm|yarn|bun)\s+(?:publish|unpublish|install|add|remove|uninstall|exec|dlx|login)|pip3?\s+(?:install|uninstall)|docker\s+(?:rm|rmi|run|exec|push|prune|system)|kubectl\s+(?:delete|apply|patch|exec|create|edit|scale)|terraform\s+(?:apply|destroy)|curl\s+.*(?:-X\s*(?:POST|PUT|DELETE|PATCH)|--data|-d\b|-F\b|-T\b|-o\b|-O\b))\b/i;

// Mutating HTTP flags for Invoke-RestMethod / Invoke-WebRequest
const PS_HTTP_MUTATING_RE = /\b(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b[^\r\n;|&]*(?:-(?:Method)\s+(?:Post|Put|Delete|Patch)|-(?:Body|OutFile|InFile)\b)/i;

// Unsafe file redirections (anything other than 2>&1, >$null, >/dev/null, >NUL)
const HARMLESS_REDIRECT_RE = /^(?:[12*]?>&\s*[12]|(?:[12*]?>)\s*(?:\$null|\/dev\/null|nul))$/i;

function hasUnsafeRedirection(unquotedCode) {
  const re = /(?:[0-6*])?>>?(?:&\s*[0-9]+|\s*[^\s;|&)]+)/g;
  let m;
  while ((m = re.exec(unquotedCode)) !== null) {
    // Ignore PowerShell comparison operators or block endings like `->`, `=>`, `<#...#>`
    const idx = m.index;
    const prev = idx > 0 ? unquotedCode[idx - 1] : '';
    if (prev === '-' || prev === '=' || prev === '#') continue;
    if (!HARMLESS_REDIRECT_RE.test(m[0].trim())) {
      return m[0].trim();
    }
  }
  return null;
}

/**
 * Analyze a PowerShell script (single or multi-line) for strict read-only safety.
 * Returns { readonlySafe: boolean, reason?: string }.
 */
export function analyzePowerShellScript(rawScript) {
  const raw = String(rawScript || '');
  if (!raw.trim()) return { readonlySafe: false, reason: 'empty_script' };
  if (containsSensitivePath(raw)) return { readonlySafe: false, reason: 'sensitive_path' };

  const noComments = stripPowerShellComments(raw);
  const masked = maskNonExecutableStringsPS(noComments);

  // 1. Check file write redirections
  const badRedir = hasUnsafeRedirection(masked);
  if (badRedir) {
    return { readonlySafe: false, reason: `ps_file_redirection:${badRedir}` };
  }

  // 2. Check PowerShell call operator `&` with dynamic target or invocation
  if (/(?:^|[\s;|&({])&\s*\$/.test(masked)) {
    return { readonlySafe: false, reason: 'ps_dynamic_call' };
  }

  // 3. Check .NET static calls `[Type]::Member` against strict read-only allowlist
  const dotnetRe = /\]::([A-Za-z_][A-Za-z0-9_]*)/g;
  let dm;
  while ((dm = dotnetRe.exec(masked)) !== null) {
    const member = dm[1].toLowerCase();
    if (!SAFE_DOTNET_STATIC_METHODS.has(member)) {
      return { readonlySafe: false, reason: `ps_dotnet_non_readonly:${dm[1]}` };
    }
  }

  // 4. Check mutating .NET instance method calls like `.Delete(`, `.WriteAllText(`, `.MoveTo(`, `.Kill(`
  const badInstanceMethodRe = /\.\s*(Delete|Remove|Create|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|MoveTo|CopyTo|Replace|Kill|Start|SetValue|DeleteValue|CreateSubKey|DeleteSubKey|DownloadFile|DownloadString|UploadFile|UploadString|Send|PostAsync|PutAsync|DeleteAsync)\s*\(/gi;
  let im;
  while ((im = badInstanceMethodRe.exec(masked)) !== null) {
    const methodName = im[1];
    if (methodName.toLowerCase() === 'replace' && isSafeStringReplaceCall(masked, im.index)) {
      continue;
    }
    return { readonlySafe: false, reason: `ps_mutating_method:${methodName}` };
  }

  // 5. Check mutating PowerShell cmdlets (`Remove-*`, `Set-*`, `New-*`, `Out-File`, etc.)
  let cm;
  PS_MUTATING_CMDLET_RE.lastIndex = 0;
  while ((cm = PS_MUTATING_CMDLET_RE.exec(masked)) !== null) {
    const cmdlet = cm[0].toLowerCase();
    if (!PS_SAFE_CMDLET_EXCEPTIONS.has(cmdlet)) {
      return { readonlySafe: false, reason: `ps_mutating_cmdlet:${cm[0]}` };
    }
  }

  // 6. Check mutating HTTP calls on Invoke-RestMethod / Invoke-WebRequest (inspect full noComments so -Method Post isn't masked)
  if (PS_HTTP_MUTATING_RE.test(noComments)) {
    return { readonlySafe: false, reason: 'ps_http_mutating' };
  }

  // 7. Check dangerous bare commands / aliases
  const badBare = masked.match(PS_BLOCKED_BARE_COMMANDS_RE);
  if (badBare) {
    return { readonlySafe: false, reason: `ps_blocked_command:${badBare[0].trim()}` };
  }

  // 8. Check mutating CLI subcommands
  if (PS_MUTATING_CLI_RE.test(noComments)) {
    return { readonlySafe: false, reason: 'ps_mutating_cli' };
  }

  // 9. Block setting environment variables via `$env:FOO = ...`
  if (/\$env:[A-Za-z_][A-Za-z0-9_]*\s*[+\-*/]?=/i.test(masked)) {
    return { readonlySafe: false, reason: 'ps_env_mutation' };
  }

  // 10. Block `New-Object` with network/process/filesystem-writing types
  if (/\bNew-Object\b/i.test(masked)) {
    return { readonlySafe: false, reason: 'ps_new_object' };
  }

  // 11. Block invoking unverified scripting runtimes (`python`, `node`, `ruby`, `perl`, `php`) or local scripts inside multi-line PS
  if (/(?:^|[\s;|&({])(?:python3?|py|node|nodejs|deno|bun|tsx|ruby|perl|php)(?=$|[\s;|&)}])/i.test(masked)) {
    // Allow strictly read-only version/test queries like `node --version`, `python --version`, `node ...cli.mjs status|list|audit|explain`
    const safeRuntimeOnly = /^\s*(?:(?:Write-Output|Write-Host)\s+[^\r\n;|&]*[;\r\n]+|\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*[^\r\n;|&]*[;\r\n]+)*(?:python3?|py|node)\s+(?:--version|-v|-V|--test|\$?\S*cli\.mjs\s+(?:status|list|audit|explain)\b)/i.test(noComments);
    if (!safeRuntimeOnly) {
      return { readonlySafe: false, reason: 'ps_invokes_runtime' };
    }
  }
  if (/(?:^|[\s;|&({])(?:\.[\\/]\S+\.(?:exe|bat|cmd|ps1|vbs|js|py))(?=$|[\s;|&)}])/i.test(masked)) {
    return { readonlySafe: false, reason: 'ps_invokes_local_executable' };
  }

  return { readonlySafe: true };
}

/**
 * Strip Python `#` comments while preserving strings.
 */
function stripPythonComments(code) {
  const s = String(code || '');
  let out = '';
  let quote = null; // "'", '"', "'''", '"""'

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (quote.length === 1 && ch === '\\' && i + 1 < s.length) {
        out += ch + s[i + 1];
        i++;
        continue;
      }
      if (s.startsWith(quote, i)) {
        out += quote;
        i += quote.length - 1;
        quote = null;
        continue;
      }
      out += ch;
      continue;
    }

    if (s.startsWith('"""', i) || s.startsWith("'''", i)) {
      quote = s.slice(i, i + 3);
      out += quote;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '#') {
      while (i < s.length && s[i] !== '\n') i++;
      if (i < s.length && s[i] === '\n') out += '\n';
      continue;
    }
    out += ch;
  }
  return out;
}

const PY_BLOCKED_PATTERNS = [
  { re: /\b(?:os\.(?:remove|unlink|rmdir|removedirs|rename|renames|replace|chmod|chown|lchown|mkdir|makedirs|truncate|system|popen|exec\w*|spawn\w*|kill|putenv|unsetenv|symlink|link|mknod))\b/, reason: 'py_os_mutation' },
  { re: /\bos\.environ\s*\[[^\]]+\]\s*=/, reason: 'py_env_mutation' },
  { re: /\bshutil\.(?:rmtree|move|copy|copy2|copyfile|copytree|chown|make_archive|unpack_archive)\b/, reason: 'py_shutil_mutation' },
  { re: /\.\s*(?:unlink|rmdir|rename|replace|write_text|write_bytes|mkdir|chmod|touch|symlink_to|hardlink_to)\s*\(/, reason: 'py_pathlib_mutation' },
  { re: /\b(?:winreg|ctypes|ftplib|smtplib|telnetlib|paramiko)\b/, reason: 'py_privileged_module' },
  { re: /\b(?:eval|exec|compile|__import__)\s*\(/, reason: 'py_dynamic_eval' },
  { re: /\bpickle\.loads?\s*\(/, reason: 'py_pickle_load' },
  { re: /\b(?:urllib\.request|http\.client|socket\.)\b/, reason: 'py_network_call' },
  { re: /\brequests\.(?:post|put|delete|patch|request)\s*\(/, reason: 'py_http_mutating' },
  { re: /\b(?:ZipFile|TarFile|tarfile\.open|zipfile\.ZipFile)\s*\([^)]*['"][wax+]/i, reason: 'py_archive_write' },
  // Detect open(...) with write/append/create/update mode (2nd positional arg or mode= kwarg)
  { re: /\bopen\s*\([^)\n]*(?:,\s*['"][^'"]*[wax+][^'"]*['"]|mode\s*=\s*['"][^'"]*[wax+][^'"]*['"])/i, reason: 'py_file_write_open' },
];

const PY_SUBPROCESS_READONLY_GIT_SUBS = new Set([
  'status', 'diff', 'log', 'show', 'branch', 'tag', 'rev-parse', 'describe',
  'blame', 'shortlog', 'ls-files', 'ls-tree', 'grep', 'cat-file', 'merge-base',
  'reflog', 'remote', 'version', 'config', 'worktree', 'stash',
]);

const PY_SUBPROCESS_DANGEROUS_TOKENS_RE = /\b(?:push|reset|clean|rebase|commit|checkout|restore|merge|cherry-pick|pull|drop|clear|delete|remove|rm|del|rmdir|remove-item|install|uninstall|publish|kill|stop|format|reg|icacls|powershell|cmd|bash|sh|curl|wget)\b/i;

function verifyPythonSubprocessSafety(code) {
  if (!/\bsubprocess\b/.test(code)) {
    return { safe: true };
  }
  if (/shell\s*=\s*True\b/.test(code)) {
    return { safe: false, reason: 'py_subprocess_shell_true' };
  }
  if (PY_SUBPROCESS_DANGEROUS_TOKENS_RE.test(code)) {
    return { safe: false, reason: 'py_subprocess_mutating_keyword' };
  }

  // Verify every literal subprocess list invocation starts with a safe read-only binary
  const callRe = /\bsubprocess\.(?:run|check_output|check_call|call|Popen)\s*\(\s*\[([^\]]+)\]/g;
  let foundAny = false;
  let m;
  while ((m = callRe.exec(code)) !== null) {
    foundAny = true;
    const argsStr = m[1];
    const rawStrLits = [...argsStr.matchAll(/['"]([^'"]+)['"]/g)].map(x => x[1]);
    const strLits = rawStrLits.map(x => x.toLowerCase());
    if (strLits.length === 0) {
      return { safe: false, reason: 'py_subprocess_dynamic_cmd' };
    }
    const bin = strLits[0].replace(/\.exe$/i, '');
    if (bin === 'git') {
      // Case-sensitive check: `-c` is dangerous config override; `-C` is safe directory switch
      if (rawStrLits.includes('-c') || strLits.includes('--global') || strLits.includes('--system')) {
        return { safe: false, reason: 'py_subprocess_git_mutating_flag' };
      }
      // Find first non-flag subcommand after git
      const sub = strLits.slice(1).find(tok => !tok.startsWith('-') && !tok.includes('/') && !tok.includes('\\')) || '';
      if (!sub || !PY_SUBPROCESS_READONLY_GIT_SUBS.has(sub)) {
        return { safe: false, reason: `py_subprocess_git_unverified:${sub}` };
      }
    } else if (!['rg', 'fd', 'where', 'which', 'python', 'python3', 'node', 'pytest'].includes(bin)) {
      return { safe: false, reason: `py_subprocess_unverified_bin:${bin}` };
    }
  }

  // If subprocess is used via a variable (e.g. `subprocess.run(cmd)`), allow ONLY if `['git', ...]`
  // appears in the script and no dangerous keywords exist (already checked above)
  if (!foundAny) {
    const hasReadonlyGitList = /\[\s*['"]git['"]\s*,/.test(code);
    if (!hasReadonlyGitList) {
      return { safe: false, reason: 'py_subprocess_unverified_dynamic' };
    }
  }

  return { safe: true };
}

/**
 * Analyze Python code (from `python -c` or a local scratch/workspace `.py` file)
 * for strict read-only safety.
 */
export function analyzePythonCode(rawCode) {
  const raw = String(rawCode || '');
  if (!raw.trim()) return { readonlySafe: false, reason: 'empty_python_code' };
  if (containsSensitivePath(raw)) return { readonlySafe: false, reason: 'sensitive_path' };

  const code = stripPythonComments(raw);
  for (const { re, reason } of PY_BLOCKED_PATTERNS) {
    if (re.test(code)) {
      return { readonlySafe: false, reason };
    }
  }

  const subRes = verifyPythonSubprocessSafety(code);
  if (!subRes.safe) {
    return { readonlySafe: false, reason: subRes.reason };
  }

  return { readonlySafe: true };
}

const NODE_BLOCKED_PATTERNS = [
  { re: /\b(?:child_process|node:child_process|worker_threads)\b/, reason: 'node_child_process' },
  { re: /\.\s*(?:writeFile|writeFileSync|appendFile|appendFileSync|rm|rmSync|rmdir|rmdirSync|unlink|unlinkSync|mkdir|mkdirSync|rename|renameSync|copyFile|copyFileSync|cp|cpSync|truncate|truncateSync|chmod|chmodSync|chown|chownSync|createWriteStream)\s*\(/, reason: 'node_fs_mutation' },
  { re: /\b(?:eval|Function)\s*\(/, reason: 'node_dynamic_eval' },
  { re: /\bprocess\.kill\s*\(/, reason: 'node_process_kill' },
  { re: /\b(?:fetch|http\.request|https\.request)\s*\(/, reason: 'node_network_call' },
];

/**
 * Analyze Node.js code (from `node -e` or a local scratch/workspace `.mjs`/`.js` file)
 * for strict read-only safety.
 */
export function analyzeNodeCode(rawCode) {
  const raw = String(rawCode || '');
  if (!raw.trim()) return { readonlySafe: false, reason: 'empty_node_code' };
  if (containsSensitivePath(raw)) return { readonlySafe: false, reason: 'sensitive_path' };

  for (const { re, reason } of NODE_BLOCKED_PATTERNS) {
    if (re.test(raw)) {
      return { readonlySafe: false, reason };
    }
  }
  return { readonlySafe: true };
}

/**
 * Check if a script path is inside Antigravity's scratch dir or an active workspace,
 * read its source (if <= 64 KB), and statically verify read-only safety.
 */
export function analyzeLocalScriptFile(scriptPath, kind, { cwd = '', workspacePaths = [] } = {}) {
  try {
    const resolved = path.isAbsolute(scriptPath)
      ? path.resolve(scriptPath)
      : path.resolve(cwd || process.cwd(), scriptPath);

    const norm = resolved.replace(/\\/g, '/').toLowerCase();
    const isScratch = norm.includes('/.gemini/antigravity/brain/') && norm.includes('/scratch/');
    const inWorkspace = [cwd, ...(workspacePaths || [])]
      .filter(Boolean)
      .some((root) => {
        const normRoot = path.resolve(root).replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '');
        return norm.startsWith(`${normRoot}/`);
      });

    if (!isScratch && !inWorkspace) {
      return { readonlySafe: false, reason: 'script_outside_workspace_or_scratch' };
    }

    if (!fs.existsSync(resolved)) {
      return { readonlySafe: false, reason: 'script_file_not_found' };
    }
    const stat = fs.statSync(resolved);
    if (!stat.isFile() || stat.size > MAX_SCRIPT_FILE_BYTES) {
      return { readonlySafe: false, reason: 'script_file_too_large' };
    }

    const source = fs.readFileSync(resolved, 'utf8');
    if (kind === 'python') return analyzePythonCode(source);
    if (kind === 'node') return analyzeNodeCode(source);
    if (kind === 'powershell') return analyzePowerShellScript(source);
    return { readonlySafe: false, reason: 'unsupported_script_kind' };
  } catch {
    return { readonlySafe: false, reason: 'script_read_error' };
  }
}
