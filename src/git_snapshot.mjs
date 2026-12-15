/**
 * Lightweight, non-invasive Git detached snapshot manager for workspace write commands.
 * Uses `git stash create` (creates a dangling commit without mutating the working tree
 * or polluting `git stash list`) so users can roll back accidental mutations via CLI.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const GIT_TIMEOUT_MS = 1800;

function runGit(args, cwd, { timeout = GIT_TIMEOUT_MS } = {}) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    timeout,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  }).trim();
}

function readSnapshotsFile(filePath) {
  try {
    if (!fs.existsSync(filePath)) return [];
    const raw = fs.readFileSync(filePath, 'utf8');
    if (!raw.trim()) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeSnapshotsFile(filePath, items) {
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmp = `${filePath}.${process.pid}.${Math.random().toString(36).slice(2, 7)}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(items, null, 2) + '\n', 'utf8');
    try {
      fs.renameSync(tmp, filePath);
    } catch {
      fs.writeFileSync(filePath, JSON.stringify(items, null, 2) + '\n', 'utf8');
      try { fs.unlinkSync(tmp); } catch {}
    }
  } catch {
    // Snapshot persistence must never break tool execution
  }
}

export function getSnapshotsPath(store) {
  return path.join(store.dataDir, 'snapshots.json');
}

/**
 * Create a non-invasive detached Git snapshot for the given workspace directory.
 * Returns metadata record on success, or null if not a Git repo / no HEAD / git error.
 */
export function createWorkspaceSnapshot(
  workspaceDir,
  { command = '', toolCallId = '', conversationId = '', decision = 'auto_approve', maxSnapshots = 30 } = {},
  store,
  now = Date.now()
) {
  if (!workspaceDir || !fs.existsSync(workspaceDir)) {
    return null;
  }

  let repoRoot = '';
  let headSha = '';
  let stashSha = '';
  try {
    repoRoot = runGit(['rev-parse', '--show-toplevel'], workspaceDir);
    if (!repoRoot) return null;
    headSha = runGit(['rev-parse', '--verify', 'HEAD'], repoRoot);
    if (!headSha) return null;
    // `git stash create` outputs a dangling commit hash when tracked files are dirty,
    // or empty string when tracked tree matches HEAD. Never touches working tree or stash reflog.
    stashSha = runGit(['stash', 'create', 'agy-smart-approve pre-exec snapshot'], repoRoot);
  } catch {
    return null;
  }

  const shortRef = (stashSha || headSha).slice(0, 8);
  const id = `snap-${now}-${shortRef}`;
  const record = {
    id,
    ts: now,
    isoTime: new Date(now).toISOString(),
    repoRoot,
    headSha,
    stashSha: stashSha || null,
    dirty: Boolean(stashSha),
    toolCallId: String(toolCallId || ''),
    conversationId: String(conversationId || ''),
    decision: String(decision || 'auto_approve'),
    command: String(command || '').slice(0, 200),
  };

  if (store) {
    const filePath = getSnapshotsPath(store);
    const limit = Math.max(5, Math.min(200, Number(maxSnapshots) || 30));
    const list = readSnapshotsFile(filePath);
    list.push(record);
    const trimmed = list.length > limit ? list.slice(-limit) : list;
    writeSnapshotsFile(filePath, trimmed);
  }

  return record;
}

/**
 * List saved snapshots (newest last or filtered by repoRoot).
 */
export function listSnapshots(store, { repoRoot = '', limit = 15 } = {}) {
  const filePath = getSnapshotsPath(store);
  let list = readSnapshotsFile(filePath);
  if (repoRoot) {
    const normTarget = path.resolve(repoRoot).toLowerCase();
    list = list.filter((s) => s?.repoRoot && path.resolve(s.repoRoot).toLowerCase() === normTarget);
  }
  const n = Math.max(1, Number(limit) || 15);
  return list.slice(-n);
}

/**
 * Roll back a Git repository to a recorded snapshot.
 * Creates a safety backup snapshot before restoring tracked files.
 */
export function rollbackToSnapshot(
  snapshotId,
  store,
  { dryRun = false, force = false, workspaceDir = '' } = {}
) {
  const filePath = getSnapshotsPath(store);
  const list = readSnapshotsFile(filePath);
  if (list.length === 0) {
    return { ok: false, error: 'no_snapshots', message: '暂无可用的工作区快照记录。' };
  }

  let target = null;
  if (!snapshotId || snapshotId === 'latest') {
    if (workspaceDir) {
      let resolvedRoot = '';
      try {
        resolvedRoot = runGit(['rev-parse', '--show-toplevel'], workspaceDir);
      } catch {}
      if (resolvedRoot) {
        const normRoot = path.resolve(resolvedRoot).toLowerCase();
        const filtered = list.filter((s) => s?.repoRoot && path.resolve(s.repoRoot).toLowerCase() === normRoot);
        target = filtered[filtered.length - 1] || null;
      }
    }
    if (!target) {
      target = list[list.length - 1];
    }
  } else {
    target = list.find((s) => s.id === snapshotId || s.id.endsWith(snapshotId)) || null;
  }

  if (!target) {
    return { ok: false, error: 'snapshot_not_found', message: `未找到快照：${snapshotId}` };
  }

  const repoRoot = target.repoRoot;
  if (!repoRoot || !fs.existsSync(repoRoot)) {
    return { ok: false, error: 'repo_missing', message: `快照对应的仓库目录不存在：${repoRoot}` };
  }

  let currentHead = '';
  try {
    currentHead = runGit(['rev-parse', '--verify', 'HEAD'], repoRoot);
  } catch (err) {
    return { ok: false, error: 'git_head_error', message: `无法读取当前仓库 HEAD：${err?.message || ''}` };
  }

  const headMoved = currentHead !== target.headSha;
  if (headMoved && !force && !dryRun) {
    return {
      ok: false,
      error: 'head_moved',
      snapshot: target,
      currentHead,
      message: `当前 HEAD (${currentHead.slice(0, 8)}) 与快照时的 HEAD (${target.headSha.slice(0, 8)}) 不同；如确认回滚提交历史，请附加 --force。`,
    };
  }

  if (target.stashSha) {
    try {
      runGit(['cat-file', '-e', `${target.stashSha}^{commit}`], repoRoot);
    } catch {
      return {
        ok: false,
        error: 'snapshot_gc_pruned',
        snapshot: target,
        message: `该快照的游离对象 (${target.stashSha.slice(0, 8)}) 已被 Git GC 回收，无法还原。`,
      };
    }
  }

  const plannedSteps = headMoved
    ? [`git reset --hard ${target.headSha}`, ...(target.stashSha ? [`git stash apply ${target.stashSha}`] : [])]
    : ['git reset --hard HEAD', ...(target.stashSha ? [`git stash apply ${target.stashSha}`] : [])];

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      snapshot: target,
      headMoved,
      plannedSteps,
      message: `预演模式：将还原到快照 ${target.id} (${target.dirty ? '含未提交改动' : '干净 HEAD'})`,
    };
  }

  // Always take a backup snapshot before mutating the working tree
  const backup = createWorkspaceSnapshot(
    repoRoot,
    { command: `pre-rollback backup (target=${target.id})`, decision: 'rollback_backup' },
    store
  );

  try {
    runGit(['reset', '--hard', target.headSha], repoRoot, { timeout: 5000 });
    if (target.stashSha) {
      runGit(['stash', 'apply', target.stashSha], repoRoot, { timeout: 5000 });
    }
  } catch (err) {
    return {
      ok: false,
      error: 'rollback_failed',
      snapshot: target,
      backup,
      message: `回滚执行失败：${err?.message || 'git error'}（已留存回滚前备份快照 ${backup?.id || '-'}）`,
    };
  }

  return {
    ok: true,
    dryRun: false,
    snapshot: target,
    backup,
    headMoved,
    message: `已成功还原工作区到快照 ${target.id}（回滚前状态已备份为 ${backup?.id || '-'}）。`,
  };
}
