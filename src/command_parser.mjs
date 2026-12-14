/**
 * Quote-aware PowerShell / POSIX compound command parser and shell-injection guard.
 * Zero external dependencies; designed for fast (<5ms) synchronous PreToolUse execution.
 */

import { stripPowerShellComments } from './script_analyzer.mjs';

const HARMLESS_REDIRECT_RE = /^(?:[12*]?>&\s*[12]|(?:[12*]?>)\s*(?:\$null|\/dev\/null|nul))$/i;
const PS_SIMPLE_ESCAPES = new Set(['0', 'a', 'b', 'e', 'f', 'n', 'r', 't', 'u', 'v', '"', "'", '`', '$', ' ']);

/**
 * Check for dangerous shell constructs outside single quotes.
 * Returns { unsafe: boolean, reason?: string }.
 */
export function detectUnsafeConstructs(rawCommand) {
  const input = stripPowerShellComments(String(rawCommand || ''));
  if (!input.trim()) {
    return { unsafe: true, reason: 'empty_command' };
  }

  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1] || '';

    // PowerShell backtick escape inside double quotes
    if (inDouble && ch === '`' && next) {
      i++;
      continue;
    }
    // Backslash escape inside double quotes (POSIX / JSON args)
    if (inDouble && ch === '\\' && (next === '"' || next === '\\' || next === '$')) {
      i++;
      continue;
    }

    if (!inDouble && ch === "'") {
      // PowerShell escaped single quote '' inside single-quoted string
      if (inSingle && next === "'") {
        i++;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }

    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      continue;
    }

    if (inSingle) {
      continue;
    }

    // Command substitution / subexpression / arithmetic expansion (unsafe even inside double quotes)
    if (ch === '$' && next === '(') {
      return { unsafe: true, reason: 'command_substitution' };
    }
    if (!inDouble && ch === '@' && next === '(') {
      return { unsafe: true, reason: 'subexpression_array' };
    }
    if (!inDouble && ch === '@' && (next === "'" || next === '"')) {
      let j = i + 2;
      while (j < input.length && (input[j] === ' ' || input[j] === '\t')) j++;
      if (input[j] === '\n' || (input[j] === '\r' && input[j + 1] === '\n')) {
        return { unsafe: true, reason: 'here_string' };
      }
    }

    // POSIX process substitution <( ) or >( )
    if (!inDouble && (ch === '<' || ch === '>') && next === '(') {
      return { unsafe: true, reason: 'process_substitution' };
    }

    // POSIX backtick command substitution: `cmd ...`
    if (ch === '`') {
      if (next && PS_SIMPLE_ESCAPES.has(next)) {
        // Likely a PowerShell escape sequence (e.g. `n, `", ``)
        i++;
        continue;
      }
      // Look ahead for a closing backtick suggesting POSIX substitution
      const closeIdx = input.indexOf('`', i + 1);
      if (closeIdx > i + 1) {
        const inner = input.slice(i + 1, closeIdx);
        if (!/[\r\n]/.test(inner)) {
          return { unsafe: true, reason: 'backtick_substitution' };
        }
      }
    }

    if (!inDouble) {
      // .NET static method invocation in PowerShell, e.g. [System.IO.File]::Delete(...)
      if (ch === ']' && next === ':' && input[i + 2] === ':') {
        return { unsafe: true, reason: 'dotnet_static_call' };
      }
      if (ch === '{') braceDepth++;
      if (ch === '}') {
        braceDepth--;
        if (braceDepth < 0) {
          return { unsafe: true, reason: 'unbalanced_braces' };
        }
      }
    }
  }

  if (inSingle || inDouble) {
    return { unsafe: true, reason: 'unbalanced_quotes' };
  }
  if (braceDepth !== 0) {
    return { unsafe: true, reason: 'unbalanced_braces' };
  }

  // Check for unsafe file redirections outside quotes
  const redirCheck = detectUnsafeRedirections(input);
  if (redirCheck.unsafe) {
    return redirCheck;
  }

  return { unsafe: false };
}

/**
 * Inspect unquoted '>' / '>>' / '<' redirections.
 * Allows harmless stderr-to-stdout (2>&1) and null sink (>$null, >/dev/null, >NUL).
 */
function detectUnsafeRedirections(input) {
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1] || '';

    if (inDouble && (ch === '`' || ch === '\\') && next) {
      i++;
      continue;
    }
    if (!inDouble && ch === "'") {
      if (inSingle && next === "'") {
        i++;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;

    if (ch === '>') {
      // Include optional leading stream number or '*'
      const prev = i > 0 ? input[i - 1] : '';
      const hasPrefix = (prev >= '0' && prev <= '6') || prev === '*';
      const start = hasPrefix && (i === 1 || /\s/.test(input[i - 2])) ? i - 1 : i;

      // Capture redirection operator + target token
      let j = i + 1;
      if (input[j] === '>') j++; // >>
      if (input[j] === '&') {
        j++;
        while (j < input.length && /\s/.test(input[j])) j++;
        while (j < input.length && /[0-9]/.test(input[j])) j++;
      } else {
        while (j < input.length && /\s/.test(input[j])) j++;
        while (j < input.length && !/[\s;|&]/.test(input[j])) j++;
      }

      const redirExpr = input.slice(start, j).trim();
      if (!HARMLESS_REDIRECT_RE.test(redirExpr)) {
        return { unsafe: true, reason: 'file_redirection', detail: redirExpr };
      }
      i = j - 1;
    }
  }

  return { unsafe: false };
}

/**
 * Split a compound command line into segments on `;`, `&&`, `||`, `|`, and newlines,
 * respecting quotes and `{ ... }` brace blocks.
 */
export function splitCompoundCommand(rawCommand) {
  const input = stripPowerShellComments(String(rawCommand || ''));
  const segments = [];
  let buf = '';
  let operatorBefore = null;
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;

  const pushSegment = (nextOp) => {
    const trimmed = buf.trim();
    if (trimmed) {
      segments.push({
        raw: trimmed,
        operatorBefore,
      });
    }
    buf = '';
    operatorBefore = nextOp;
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1] || '';

    if (inDouble && ch === '`' && next) {
      buf += ch + next;
      i++;
      continue;
    }
    if (inDouble && ch === '\\' && (next === '"' || next === '\\' || next === '$')) {
      buf += ch + next;
      i++;
      continue;
    }
    if (!inDouble && ch === "'") {
      if (inSingle && next === "'") {
        buf += "''";
        i++;
        continue;
      }
      inSingle = !inSingle;
      buf += ch;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      buf += ch;
      continue;
    }

    if (!inSingle && !inDouble) {
      if (ch === '{') {
        braceDepth++;
        buf += ch;
        continue;
      }
      if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        buf += ch;
        continue;
      }

      if (braceDepth === 0) {
        if (ch === '\r') continue;
        if (ch === '\n') {
          pushSegment('\n');
          continue;
        }
        if (ch === ';') {
          pushSegment(';');
          continue;
        }
        if (ch === '&' && next === '&') {
          pushSegment('&&');
          i++;
          continue;
        }
        if (ch === '|' && next === '|') {
          pushSegment('||');
          i++;
          continue;
        }
        if (ch === '|') {
          pushSegment('|');
          continue;
        }
      }
    }

    buf += ch;
  }

  pushSegment(null);
  return segments;
}

/**
 * Tokenize a single command segment while preserving quote metadata and brace blocks.
 * Strips harmless redirections like `2>&1` or `>$null`.
 */
export function tokenizeSegment(segmentRaw) {
  const input = String(segmentRaw || '').trim();
  const tokens = [];
  let cur = '';
  let quoted = false;
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let hasToken = false;

  const flush = () => {
    if (!hasToken) return;
    const val = cur;
    tokens.push({ value: val, quoted });
    cur = '';
    quoted = false;
    hasToken = false;
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1] || '';

    if (inDouble && ch === '`' && next) {
      cur += next;
      i++;
      continue;
    }
    if (inDouble && ch === '\\' && (next === '"' || next === '\\' || next === '$')) {
      cur += next;
      i++;
      continue;
    }
    if (!inDouble && ch === "'") {
      if (inSingle && next === "'") {
        cur += "'";
        i++;
        continue;
      }
      inSingle = !inSingle;
      quoted = true;
      hasToken = true;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      quoted = true;
      hasToken = true;
      continue;
    }

    if (!inSingle && !inDouble) {
      if (ch === '{') {
        braceDepth++;
        cur += ch;
        hasToken = true;
        continue;
      }
      if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        cur += ch;
        hasToken = true;
        continue;
      }
      if (braceDepth === 0 && /\s/.test(ch)) {
        flush();
        continue;
      }
    }

    cur += ch;
    hasToken = true;
  }
  flush();

  // Filter out standalone harmless redirect tokens (e.g. `2>&1`, `>$null`, or `>` followed by `$null`)
  const cleaned = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (!t.quoted && HARMLESS_REDIRECT_RE.test(t.value)) {
      continue;
    }
    if (
      !t.quoted &&
      /^[12*]?>$/.test(t.value) &&
      i + 1 < tokens.length &&
      /^(?:\$null|\/dev\/null|nul)$/i.test(tokens[i + 1].value)
    ) {
      i++;
      continue;
    }
    cleaned.push(t);
  }

  return cleaned;
}

/**
 * Full command parser combining safety check, compound splitting, and tokenization.
 */
export function parseCommandLine(rawCommand) {
  const safety = detectUnsafeConstructs(rawCommand);
  if (safety.unsafe) {
    return {
      ok: false,
      unsafeReason: safety.reason,
      detail: safety.detail || '',
      segments: [],
    };
  }

  const rawSegments = splitCompoundCommand(rawCommand);
  if (rawSegments.length === 0) {
    return {
      ok: false,
      unsafeReason: 'empty_command',
      detail: '',
      segments: [],
    };
  }

  const segments = [];
  for (const seg of rawSegments) {
    const tokens = tokenizeSegment(seg.raw);
    if (tokens.length === 0) continue;

    // Detect PowerShell variable assignment statements like `$x = ...` or `$env:FOO = ...`
    if (
      tokens.length >= 2 &&
      !tokens[0].quoted &&
      /^\$[A-Za-z_][A-Za-z0-9_:]*$/.test(tokens[0].value) &&
      !tokens[1].quoted &&
      /^[+\-*/]?=$/.test(tokens[1].value)
    ) {
      return {
        ok: false,
        unsafeReason: 'variable_assignment',
        detail: seg.raw.slice(0, 80),
        segments: [],
      };
    }

    // Detect PowerShell call operator `&` with dynamic variable or expression
    if (tokens[0].value === '&' && !tokens[0].quoted) {
      if (tokens.length < 2 || (!tokens[1].quoted && tokens[1].value.startsWith('$'))) {
        return {
          ok: false,
          unsafeReason: 'dynamic_call_operator',
          detail: seg.raw.slice(0, 80),
          segments: [],
        };
      }
      // Literal `& "git" status` -> unwrap literal executable safely
      tokens.shift();
    }

    // Detect POSIX leading env vars `FOO=bar cmd ...` (safe only if value has no substitution and cmd follows)
    while (
      tokens.length > 1 &&
      !tokens[0].quoted &&
      /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[0].value)
    ) {
      tokens.shift();
    }

    // Detect dynamic executable name (`$cmd arg1`)
    if (!tokens[0].quoted && tokens[0].value.startsWith('$')) {
      return {
        ok: false,
        unsafeReason: 'dynamic_executable',
        detail: tokens[0].value,
        segments: [],
      };
    }

    segments.push({
      raw: seg.raw,
      operatorBefore: seg.operatorBefore,
      tokens,
    });
  }

  if (segments.length === 0) {
    return {
      ok: false,
      unsafeReason: 'empty_command',
      detail: '',
      segments: [],
    };
  }

  return {
    ok: true,
    unsafeReason: null,
    detail: '',
    segments,
  };
}
