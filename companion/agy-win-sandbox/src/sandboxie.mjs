/**
 * Windows 10/11 OS-level terminal sandbox runner backed by Sandboxie-Plus (SbieDrv.sys).
 * Zero third-party npm dependencies.
 *
 * Isolation guarantees:
 * - Active workspace gets direct read/write (`OpenFilePath`), never broad roots (C:\, %USERPROFILE%, Windows).
 * - Outside workspace: Copy-on-Write (CoW) inside Sandboxie's virtual folder; host files are never modified.
 * - Sensitive credential directories (.ssh, .aws, .gnupg, .kube, .gemini/config, browser profiles, etc.)
 *   are marked `ClosedFilePath` (completely invisible inside the sandbox).
 * - Offline by default (`AgySandbox`): `NetworkAccess=*,Block` + `ClosedFilePath=InternetAccessDevices`.
 * - Drops admin rights (`DropAdminRights=y`) and blocks network file shares (`BlockNetworkFiles=y`).
 */

import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const OFFLINE_BOX = 'AgySandbox';
export const ONLINE_BOX = 'AgySandboxNet';

const DEFAULT_TIMEOUT_MS = 60_000;
const MAX_TIMEOUT_MS = 300_000;
const MAX_OUTPUT_CHARS = 32_000;

export function findSandboxieDir() {
  const candidates = [
    process.env.AGY_SANDBOXIE_DIR,
    'C:\\Program Files\\Sandboxie-Plus',
    'C:\\Program Files (x86)\\Sandboxie-Plus',
  ].filter(Boolean);

  for (const dir of candidates) {
    const startExe = path.join(dir, 'Start.exe');
    const iniExe = path.join(dir, 'SbieIni.exe');
    if (fs.existsSync(startExe) && fs.existsSync(iniExe)) {
      return { dir, startExe, iniExe };
    }
  }
  return null;
}

export function getSensitiveClosedPaths() {
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  return [
    path.join(home, '.ssh'),
    path.join(home, '.aws'),
    path.join(home, '.gnupg'),
    path.join(home, '.kube'),
    path.join(home, '.docker'),
    path.join(home, '.gemini', 'config'),
    path.join(home, '.config', 'gh'),
    path.join(home, '.npmrc'),
    path.join(home, '.pypirc'),
    path.join(home, '.netrc'),
    path.join(home, '.git-credentials'),
    path.join(localAppData, 'Google', 'Chrome', 'User Data'),
    path.join(localAppData, 'Microsoft', 'Edge', 'User Data'),
    path.join(appData, 'Mozilla', 'Firefox', 'Profiles'),
  ];
}

export function isSafeWorkspaceRoot(dirPath) {
  if (!dirPath || typeof dirPath !== 'string') return false;
  const resolved = path.resolve(dirPath);
  const norm = resolved.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  if (!norm) return false;
  // Block drive roots like `c:` or `/`
  if (/^[a-z]:$/.test(norm) || norm === '/') return false;

  const home = os.homedir().replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  if (norm === home) return false;
  // Block direct children of Windows / Program Files / .gemini/config
  if (/^[a-z]:\/(?:windows|program files|program files \(x86\)|programdata)(?:\/|$)/.test(norm)) {
    return false;
  }
  if (norm === `${home}/.gemini` || norm.startsWith(`${home}/.gemini/config`)) {
    return false;
  }
  return true;
}

function runSyncHidden(exe, args, { timeout = 10_000 } = {}) {
  return spawnSync(exe, args, {
    encoding: 'utf8',
    timeout,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function queryServiceState(serviceName) {
  const res = runSyncHidden('sc.exe', ['query', serviceName], { timeout: 4000 });
  const out = `${res.stdout || ''}\n${res.stderr || ''}`;
  if (/STATE\s*:\s*4\s+RUNNING/i.test(out)) return 'running';
  if (/STATE\s*:\s*1\s+STOPPED/i.test(out)) return 'stopped';
  if (res.status !== 0) return 'not_found';
  return 'unknown';
}

export function getSandboxStatus() {
  const loc = findSandboxieDir();
  if (!loc) {
    return {
      installed: false,
      ready: false,
      error: 'Sandboxie-Plus not found in C:\\Program Files\\Sandboxie-Plus',
    };
  }
  const driver = queryServiceState('SbieDrv');
  const service = queryServiceState('SbieSvc');
  const iniQuery = runSyncHidden(loc.iniExe, ['query', OFFLINE_BOX, 'Enabled']);
  const offlineConfigured = iniQuery.status === 0 && /y/i.test(iniQuery.stdout || '');
  return {
    installed: true,
    ready: driver === 'running' && service === 'running',
    dir: loc.dir,
    driver,
    service,
    offlineBox: OFFLINE_BOX,
    onlineBox: ONLINE_BOX,
    offlineConfigured,
  };
}

/**
 * Configure a Sandboxie-Plus box for an execution run.
 * Uses SbieIni.exe (communicates with SbieSvc, requires no UAC).
 */
export function configureSandboxBox(
  loc,
  {
    boxName = OFFLINE_BOX,
    allowNetwork = false,
    openPaths = [],
    extraClosedPaths = [],
  }
) {
  const ini = (...args) => {
    const res = runSyncHidden(loc.iniExe, args, { timeout: 5000 });
    if (res.status !== 0) {
      throw new Error(`SbieIni failed (${args.join(' ')}): ${res.stderr || res.stdout || res.status}`);
    }
  };

  ini('set', boxName, 'Enabled', 'y');
  ini('set', boxName, 'ConfigLevel', '10');
  ini('set', boxName, 'AutoRecover', 'n');
  ini('set', boxName, 'DropAdminRights', 'y');
  ini('set', boxName, 'BlockNetworkFiles', 'y');
  ini('set', boxName, 'BoxNameTitle', 'n');

  // Reset dynamic path lists cleanly before repopulating
  const closedList = [
    ...(allowNetwork ? [] : ['InternetAccessDevices']),
    ...getSensitiveClosedPaths(),
    ...extraClosedPaths,
  ];
  const uniqueClosed = [...new Set(closedList.filter(Boolean))];
  if (uniqueClosed.length > 0) {
    ini('set', boxName, 'ClosedFilePath', uniqueClosed[0]);
    for (let i = 1; i < uniqueClosed.length; i++) {
      ini('append', boxName, 'ClosedFilePath', uniqueClosed[i]);
    }
  }

  if (allowNetwork) {
    // Delete NetworkAccess block if previously set on this box
    runSyncHidden(loc.iniExe, ['delete', boxName, 'NetworkAccess', '*'], { timeout: 5000 });
  } else {
    ini('set', boxName, 'NetworkAccess', '*,Block');
  }

  const validOpen = [...new Set(openPaths.filter(Boolean).map((p) => path.resolve(p)))];
  if (validOpen.length > 0) {
    ini('set', boxName, 'OpenFilePath', validOpen[0]);
    ini('set', boxName, 'OpenPipePath', validOpen[0]);
    for (let i = 1; i < validOpen.length; i++) {
      ini('append', boxName, 'OpenFilePath', validOpen[i]);
      ini('append', boxName, 'OpenPipePath', validOpen[i]);
    }
  }

  // Reload Sandboxie driver configuration so rules take immediate effect
  const reloadRes = runSyncHidden(loc.startExe, ['/reload'], { timeout: 5000 });
  if (reloadRes.status !== 0) {
    throw new Error(`Sandboxie /reload failed: ${reloadRes.stderr || reloadRes.stdout || reloadRes.status}`);
  }
}

function escapePsSingle(s) {
  return String(s).replace(/'/g, "''");
}

function clipOutput(text, maxChars = MAX_OUTPUT_CHARS) {
  const s = String(text || '');
  if (s.length <= maxChars) return { text: s, truncated: false };
  const half = Math.floor(maxChars * 0.65);
  const tail = maxChars - half - 48;
  return {
    text: `${s.slice(0, half)}\n... [truncated ${s.length - maxChars} chars] ...\n${s.slice(-tail)}`,
    truncated: true,
  };
}

function spawnWithTimeout(exe, args, timeoutMs) {
  return new Promise((resolve) => {
    const child = spawn(exe, args, {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill(); } catch {}
    }, timeoutMs);

    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ status: -1, timedOut, error: err.message });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ status: code ?? -1, timedOut, error: null });
    });
  });
}

/**
 * Execute a shell command inside Sandboxie-Plus with kernel-level isolation.
 */
export async function runInSandbox({
  command,
  cwd,
  workspaceDir,
  shell = 'powershell',
  allowNetwork = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  extraClosedPaths = [],
}) {
  if (!command || !String(command).trim()) {
    return { ok: false, error: 'Missing required `command` parameter.' };
  }

  const loc = findSandboxieDir();
  if (!loc) {
    return { ok: false, error: 'Sandboxie-Plus is not installed (expected C:\\Program Files\\Sandboxie-Plus).' };
  }

  const effectiveWorkspace = path.resolve(workspaceDir || cwd || process.cwd());
  const effectiveCwd = path.resolve(cwd || effectiveWorkspace);
  if (!fs.existsSync(effectiveWorkspace)) {
    return { ok: false, error: `Workspace directory does not exist: ${effectiveWorkspace}` };
  }
  if (!isSafeWorkspaceRoot(effectiveWorkspace)) {
    return {
      ok: false,
      error: `Refusing to grant direct sandbox write access to overly broad or protected root: ${effectiveWorkspace}`,
    };
  }
  if (!fs.existsSync(effectiveCwd)) {
    return { ok: false, error: `Working directory does not exist: ${effectiveCwd}` };
  }

  const clampedTimeout = Math.max(2000, Math.min(MAX_TIMEOUT_MS, Number(timeoutMs) || DEFAULT_TIMEOUT_MS));
  const boxName = allowNetwork ? ONLINE_BOX : OFFLINE_BOX;

  // Per-run exchange directory under %TEMP% for reliable UTF-8 stdout/stderr/exitCode capture
  const runId = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const runDir = path.join(os.tmpdir(), 'agy-win-sandbox', 'runs', runId);
  fs.mkdirSync(runDir, { recursive: true });

  const runnerCmdPath = path.join(runDir, 'runner.cmd');
  const payloadPath = path.join(runDir, shell === 'cmd' ? 'payload.cmd' : 'payload.ps1');
  const stdoutPath = path.join(runDir, 'stdout.txt');
  const stderrPath = path.join(runDir, 'stderr.txt');
  const exitPath = path.join(runDir, 'exitcode.txt');

  try {
    configureSandboxBox(loc, {
      boxName,
      allowNetwork: Boolean(allowNetwork),
      openPaths: [effectiveWorkspace, runDir],
      extraClosedPaths,
    });

    if (shell === 'cmd') {
      fs.writeFileSync(payloadPath, `@echo off\r\nchcp 65001 >nul\r\n${command}\r\n`, 'utf8');
      fs.writeFileSync(
        runnerCmdPath,
        [
          '@echo off',
          'chcp 65001 >nul',
          `cd /d "${effectiveCwd}"`,
          `call "${payloadPath}" 1>"${stdoutPath}" 2>"${stderrPath}"`,
          'set "EC=%ERRORLEVEL%"',
          `>"${exitPath}" echo %EC%`,
          'exit /b %EC%',
        ].join('\r\n') + '\r\n',
        'utf8'
      );
    } else {
      fs.writeFileSync(
        payloadPath,
        [
          '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
          '$OutputEncoding = [System.Text.Encoding]::UTF8',
          `Set-Location -LiteralPath '${escapePsSingle(effectiveCwd)}'`,
          command,
        ].join('\r\n') + '\r\n',
        'utf8'
      );
      fs.writeFileSync(
        runnerCmdPath,
        [
          '@echo off',
          'chcp 65001 >nul',
          `cd /d "${effectiveCwd}"`,
          `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${payloadPath}" 1>"${stdoutPath}" 2>"${stderrPath}"`,
          'set "EC=%ERRORLEVEL%"',
          `>"${exitPath}" echo %EC%`,
          'exit /b %EC%',
        ].join('\r\n') + '\r\n',
        'utf8'
      );
    }

    const startedAt = Date.now();
    const proc = await spawnWithTimeout(
      loc.startExe,
      [
        `/box:${boxName}`,
        '/wait',
        'cmd.exe',
        '/d',
        '/c',
        runnerCmdPath,
      ],
      clampedTimeout
    );
    const durationMs = Date.now() - startedAt;

    if (proc.timedOut) {
      // Terminate lingering processes inside the box on timeout
      runSyncHidden(loc.startExe, [`/box:${boxName}`, '/nosbiectrl', '/terminate'], { timeout: 5000 });
    }

    const rawStdout = fs.existsSync(stdoutPath) ? fs.readFileSync(stdoutPath, 'utf8') : '';
    const rawStderr = fs.existsSync(stderrPath) ? fs.readFileSync(stderrPath, 'utf8') : '';
    const exitText = fs.existsSync(exitPath) ? fs.readFileSync(exitPath, 'utf8').trim() : '';
    const exitCode = exitText !== '' && Number.isFinite(Number(exitText)) ? Number(exitText) : proc.status;

    const stdout = clipOutput(rawStdout);
    const stderr = clipOutput(rawStderr);

    return {
      ok: !proc.timedOut && !proc.error,
      timedOut: proc.timedOut,
      error: proc.timedOut ? `Command timed out after ${clampedTimeout}ms` : proc.error,
      boxName,
      allowNetwork: Boolean(allowNetwork),
      workspaceDir: effectiveWorkspace,
      cwd: effectiveCwd,
      exitCode,
      durationMs,
      stdout: stdout.text,
      stderr: stderr.text,
      truncated: stdout.truncated || stderr.truncated,
    };
  } catch (err) {
    return {
      ok: false,
      boxName,
      error: String(err?.message || err),
    };
  } finally {
    try {
      fs.rmSync(runDir, { recursive: true, force: true });
    } catch {}
  }
}

/**
 * Delete accumulated Copy-on-Write contents from the sandbox box(es).
 */
export function cleanSandboxBox(boxName = 'all') {
  const loc = findSandboxieDir();
  if (!loc) {
    return { ok: false, error: 'Sandboxie-Plus is not installed.' };
  }
  const targets = boxName === 'all' ? [OFFLINE_BOX, ONLINE_BOX] : [boxName];
  const results = [];
  for (const box of targets) {
    runSyncHidden(loc.startExe, [`/box:${box}`, '/nosbiectrl', '/terminate'], { timeout: 5000 });
    const res = runSyncHidden(
      loc.startExe,
      [`/box:${box}`, '/nosbiectrl', '/silent', '/wait', 'delete_contents'],
      { timeout: 15_000 }
    );
    results.push({ box, status: res.status });
  }
  return { ok: true, cleaned: results };
}
