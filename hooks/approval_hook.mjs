#!/usr/bin/env node
/**
 * Antigravity lifecycle hook entrypoint for agy-smart-approve.
 * Reads JSON payload from stdin, evaluates PreToolUse/PostToolUse, writes strict JSON to stdout.
 */

import { createStore } from '../src/state_store.mjs';
import { processHookPayloadAsync } from '../src/engine.mjs';

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function main() {
  const raw = await readStdin();
  if (!raw) {
    process.stdout.write('{}\n');
    return;
  }

  let payload = null;
  try {
    payload = JSON.parse(raw);
  } catch {
    process.stdout.write('{}\n');
    return;
  }

  const store = createStore();
  const result = await processHookPayloadAsync(payload, store);
  process.stdout.write(JSON.stringify(result) + '\n');
}

main().catch(() => {
  try {
    process.stdout.write('{}\n');
  } catch {}
  process.exit(0);
});
