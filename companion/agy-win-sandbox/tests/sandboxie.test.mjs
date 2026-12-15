import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  cleanSandboxBox,
  getSandboxStatus,
  isSafeWorkspaceRoot,
  runInSandbox,
} from '../src/sandboxie.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SERVER_PATH = path.resolve(__dirname, '..', 'src', 'mcp_server.mjs');

test('sandboxie: isSafeWorkspaceRoot rejects broad or protected roots', () => {
  assert.equal(isSafeWorkspaceRoot('C:\\'), false);
  assert.equal(isSafeWorkspaceRoot('E:\\'), false);
  assert.equal(isSafeWorkspaceRoot(os.homedir()), false);
  assert.equal(isSafeWorkspaceRoot('C:\\Windows'), false);
  assert.equal(isSafeWorkspaceRoot('C:\\Windows\\System32'), false);
  assert.equal(isSafeWorkspaceRoot(path.join(os.homedir(), '.gemini', 'config')), false);
  assert.equal(isSafeWorkspaceRoot('E:\\Co-opProject\\Agy-smart-approve'), true);
});

test('sandboxie live: verifies workspace write, outside CoW isolation, secret hide, and offline network block', async (t) => {
  const status = getSandboxStatus();
  if (!status.ready) {
    t.skip(`Sandboxie-Plus not ready on this host: ${JSON.stringify(status)}`);
    return;
  }

  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-sbie-test-'));
  const wsDir = path.join(base, 'workspace');
  const outsideDir = path.join(base, 'outside_host');
  const secretDir = path.join(base, 'fake_secret');
  fs.mkdirSync(wsDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.mkdirSync(secretDir, { recursive: true });
  fs.writeFileSync(path.join(secretDir, 'id_rsa'), 'TOP_SECRET_KEY', 'utf8');

  try {
    const insideFile = path.join(wsDir, 'inside.txt');
    const outsideFile = path.join(outsideDir, 'escaped.txt');
    const secretFile = path.join(secretDir, 'id_rsa');

    const psCmd = [
      `Set-Content -LiteralPath '${insideFile}' -Value 'ws_persisted' -Encoding UTF8`,
      `try { Set-Content -LiteralPath '${outsideFile}' -Value 'cow_only' -Encoding UTF8; Write-Output 'OUTSIDE_WRITE=ok_in_box' } catch { Write-Output 'OUTSIDE_WRITE=blocked' }`,
      `try { $v = Get-Content -LiteralPath '${secretFile}' -ErrorAction Stop; Write-Output ('SECRET_READ=LEAKED:' + $v) } catch { Write-Output 'SECRET_READ=BLOCKED' }`,
      `try { $c = New-Object System.Net.Sockets.TcpClient; $ar = $c.BeginConnect('1.1.1.1', 80, $null, $null); $ok = $ar.AsyncWaitHandle.WaitOne(1500, $false); if ($ok -and $c.Connected) { $c.EndConnect($ar); Write-Output 'NET=OPEN' } else { Write-Output 'NET=BLOCKED' }; $c.Close() } catch { Write-Output 'NET=BLOCKED' }`,
    ].join('\n');

    const res = await runInSandbox({
      command: psCmd,
      cwd: wsDir,
      workspaceDir: wsDir,
      allowNetwork: false,
      timeoutMs: 25_000,
      extraClosedPaths: [secretDir],
    });

    assert.equal(res.ok, true, `Sandbox run failed: ${JSON.stringify(res)}`);
    assert.equal(res.exitCode, 0);
    // 1. Inside workspace write persisted directly to host
    assert.equal(fs.existsSync(insideFile), true);
    assert.match(fs.readFileSync(insideFile, 'utf8'), /ws_persisted/);
    // 2. Outside workspace write NEVER escaped onto host filesystem (CoW only)
    assert.equal(fs.existsSync(outsideFile), false, 'Outside write escaped onto host!');
    // 3. ClosedFilePath secret directory completely blocked/invisible
    assert.match(res.stdout, /SECRET_READ=BLOCKED/, `Secret leaked! stdout=${res.stdout}`);
    // 4. Offline box blocked outbound TCP connection at kernel level
    assert.match(res.stdout, /NET=BLOCKED/, `Network was not blocked! stdout=${res.stdout}`);
  } finally {
    cleanSandboxBox('AgySandbox');
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('mcp_server: JSON-RPC initialize, tools/list, and sandbox_status work over stdio', async () => {
  const child = spawn(process.execPath, [SERVER_PATH], {
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });

  const responses = [];
  let buf = '';
  const waiters = new Map();

  child.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      responses.push(msg);
      const w = waiters.get(msg.id);
      if (w) {
        waiters.delete(msg.id);
        w(msg);
      }
    }
  });

  const rpc = (id, method, params = {}) =>
    new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`RPC timeout for ${method}`)), 5000);
      waiters.set(id, (msg) => {
        clearTimeout(t);
        resolve(msg);
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });

  try {
    const init = await rpc(1, 'initialize', { protocolVersion: '2024-11-05' });
    assert.equal(init.result?.serverInfo?.name, 'agy-win-sandbox');

    const listed = await rpc(2, 'tools/list');
    const names = (listed.result?.tools || []).map((t) => t.name);
    assert.deepEqual(names, ['sandbox_exec', 'sandbox_status', 'sandbox_clean']);

    const statusRes = await rpc(3, 'tools/call', { name: 'sandbox_status', arguments: {} });
    const parsedStatus = JSON.parse(statusRes.result?.content?.[0]?.text || '{}');
    assert.equal(typeof parsedStatus.installed, 'boolean');
  } finally {
    child.kill();
  }
});
