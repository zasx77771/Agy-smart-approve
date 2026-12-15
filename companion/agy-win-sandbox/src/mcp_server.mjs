#!/usr/bin/env node
/**
 * Zero-dependency MCP stdio server (JSON-RPC 2.0) for agy-win-sandbox.
 * Exposes kernel-sandboxed Windows command execution via Sandboxie-Plus.
 */

import readline from 'node:readline';
import {
  OFFLINE_BOX,
  ONLINE_BOX,
  cleanSandboxBox,
  getSandboxStatus,
  runInSandbox,
} from './sandboxie.mjs';

const SERVER_INFO = {
  name: 'agy-win-sandbox',
  version: '0.1.0',
};

const TOOLS = [
  {
    name: 'sandbox_exec',
    description:
      'Execute a PowerShell or CMD command inside a Windows OS-level Sandboxie-Plus kernel sandbox. ' +
      'Writes inside workspaceDir persist directly; writes outside workspaceDir are isolated via Copy-on-Write; ' +
      'sensitive user credential directories (.ssh, .aws, .gemini/config, browser profiles) are completely hidden; ' +
      'network access is blocked by default unless allowNetwork=true.',
    inputSchema: {
      type: 'object',
      properties: {
        command: {
          type: 'string',
          description: 'PowerShell or CMD command string to run inside the sandbox.',
        },
        cwd: {
          type: 'string',
          description: 'Working directory for the command (absolute path inside the active workspace).',
        },
        workspaceDir: {
          type: 'string',
          description: 'Active workspace root granted direct write access (defaults to cwd).',
        },
        shell: {
          type: 'string',
          enum: ['powershell', 'cmd'],
          description: 'Shell interpreter (default: powershell).',
        },
        allowNetwork: {
          type: 'boolean',
          description: 'Allow outbound network access (default: false — offline kernel-blocked sandbox).',
        },
        timeoutMs: {
          type: 'integer',
          description: 'Execution timeout in milliseconds (2000..300000, default: 60000).',
        },
        toolSummary: {
          type: 'string',
          description: 'Brief 2-5 word summary of the command task.',
        },
      },
      required: ['command', 'cwd'],
    },
  },
  {
    name: 'sandbox_status',
    description: 'Check Sandboxie-Plus installation, SbieDrv/SbieSvc driver health, and configured sandbox boxes.',
    inputSchema: {
      type: 'object',
      properties: {
        toolSummary: { type: 'string' },
      },
    },
  },
  {
    name: 'sandbox_clean',
    description: 'Terminate lingering sandboxed processes and clear Copy-on-Write scratch contents inside the sandbox box.',
    inputSchema: {
      type: 'object',
      properties: {
        box: {
          type: 'string',
          enum: ['all', OFFLINE_BOX, ONLINE_BOX],
          description: 'Which sandbox box to clean (default: all).',
        },
        toolSummary: { type: 'string' },
      },
    },
  },
];

function sendMessage(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: '2.0', id, result });
}

function sendError(id, code, message) {
  sendMessage({ jsonrpc: '2.0', id, error: { code, message } });
}

function formatExecResult(res) {
  if (!res.ok && res.exitCode === undefined) {
    return {
      isError: true,
      content: [{ type: 'text', text: `[sandbox_exec error] ${res.error || 'unknown error'}` }],
    };
  }
  const header = [
    `[Sandboxie ${res.boxName} | network=${res.allowNetwork ? 'on' : 'blocked'} | exit=${res.exitCode} | ${res.durationMs}ms]`,
    res.timedOut ? `[TIMEOUT] ${res.error}` : null,
  ].filter(Boolean).join('\n');

  const parts = [header];
  if (res.stdout) parts.push(`--- STDOUT ---\n${res.stdout}`);
  if (res.stderr) parts.push(`--- STDERR ---\n${res.stderr}`);
  if (!res.stdout && !res.stderr) parts.push('(no output)');

  return {
    isError: Boolean(res.timedOut || res.error),
    content: [{ type: 'text', text: parts.join('\n') }],
  };
}

async function handleRequest(msg) {
  const { id, method, params } = msg || {};
  if (!method) return;

  // Notifications have no id
  if (id === undefined || id === null) {
    return;
  }

  if (method === 'initialize') {
    const clientVersion = params?.protocolVersion || '2024-11-05';
    sendResult(id, {
      protocolVersion: clientVersion,
      capabilities: {
        tools: {},
      },
      serverInfo: SERVER_INFO,
    });
    return;
  }

  if (method === 'ping') {
    sendResult(id, {});
    return;
  }

  if (method === 'tools/list') {
    sendResult(id, { tools: TOOLS });
    return;
  }

  if (method === 'tools/call') {
    const toolName = String(params?.name || '');
    const args = params?.arguments || {};

    try {
      if (toolName === 'sandbox_status') {
        const status = getSandboxStatus();
        sendResult(id, {
          isError: !status.ready,
          content: [{ type: 'text', text: JSON.stringify(status, null, 2) }],
        });
        return;
      }

      if (toolName === 'sandbox_clean') {
        const cleaned = cleanSandboxBox(args.box || 'all');
        sendResult(id, {
          isError: !cleaned.ok,
          content: [{ type: 'text', text: JSON.stringify(cleaned, null, 2) }],
        });
        return;
      }

      if (toolName === 'sandbox_exec') {
        const res = await runInSandbox({
          command: args.command,
          cwd: args.cwd,
          workspaceDir: args.workspaceDir || args.cwd,
          shell: args.shell === 'cmd' ? 'cmd' : 'powershell',
          allowNetwork: Boolean(args.allowNetwork),
          timeoutMs: args.timeoutMs,
        });
        sendResult(id, formatExecResult(res));
        return;
      }

      sendError(id, -32601, `Unknown tool: ${toolName}`);
    } catch (err) {
      sendResult(id, {
        isError: true,
        content: [{ type: 'text', text: `Tool execution failed: ${err?.message || err}` }],
      });
    }
    return;
  }

  sendError(id, -32601, `Method not found: ${method}`);
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return;
  }
  handleRequest(msg).catch((err) => {
    if (msg?.id !== undefined && msg?.id !== null) {
      sendError(msg.id, -32603, String(err?.message || err));
    }
  });
});
