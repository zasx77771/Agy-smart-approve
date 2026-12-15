/**
 * Human-readable Chinese explanation generator for command signatures,
 * risk blocks, auto-approvals, and first-time confirmation prompts.
 */

import path from 'node:path';

const BLOCK_REASON_LABELS = [
  [/^blocked_command:(?:rm|rmdir|rd|del|erase|remove-item|ri|shred|srm)$/i, '删除文件或目录'],
  [/^blocked_command:(?:clear-content|clc|clear-item)$/i, '清空文件或条目内容'],
  [/^blocked_command:(?:stop-process|kill|pkill|killall|taskkill|spps)$/i, '强制终止运行中的进程'],
  [/^blocked_command:(?:shutdown|restart-computer|stop-computer)$/i, '关机或重启计算机'],
  [/^blocked_command:(?:reg|regedit|remove-itemproperty)$/i, '修改 Windows 注册表'],
  [/^blocked_command:(?:chmod|chown|chgrp|icacls|takeown|cacls|set-acl)$/i, '修改文件或目录访问权限'],
  [/^blocked_command:set-executionpolicy$/i, '修改 PowerShell 脚本执行策略'],
  [/^blocked_command:(?:sudo|su|runas|doas)$/i, '提权执行命令'],
  [/^blocked_command:(?:format|diskpart|dd|mkfs|fdisk|bcdedit|vssadmin|wbadmin|cipher)$/i, '磁盘/引导/卷影等底层系统操作'],
  [/^blocked_command:(?:sc|schtasks|netsh|route|iptables|ufw|firewall-cmd|msiexec|wmic)$/i, '修改系统服务、计划任务或网络配置'],
  [/^blocked_command:(?:iex|invoke-expression|invoke-command|icm|eval|exec)$/i, '动态执行任意字符串或远程命令'],
  [/^blocked_command:(?:start-process|saps|start)$/i, '启动独立外部进程'],
  [/^blocked_command:(?:ssh|scp|sftp|ftp|rsync|nc|ncat|netcat|telnet)$/i, '远程主机连接或网络文件传输'],
  [/^blocked_command:(?:npx|pnpx|bunx)$/i, '直接下载并执行远程包命令'],
  [/^blocked_command:(?:foreach-object|%|foreach|xargs)$/i, '批量迭代执行命令'],
  [/^blocked_command:(.+)$/i, (_, cmd) => `高危系统命令 (${cmd})`],
  [/^git_blocked_subcommand:push$/i, '推送代码到远程仓库 (git push)'],
  [/^git_blocked_subcommand:clean$/i, '清理未跟踪文件 (git clean)'],
  [/^git_blocked_subcommand:rebase$/i, '改写 Git 提交历史 (git rebase)'],
  [/^git_blocked_subcommand:(.+)$/i, (_, sub) => `高风险 Git 操作 (git ${sub})`],
  [/^git_reset_hard$/i, '强制回滚本地修改 (git reset --hard)'],
  [/^git_branch_delete$/i, '删除 Git 分支'],
  [/^git_tag_delete$/i, '删除 Git 标签'],
  [/^git_.*_force$/i, '强制覆盖工作区文件 (git force)'],
  [/^git_stash_destructive$/i, '永久丢弃 Git 暂存记录 (git stash drop/clear)'],
  [/^git_remote_mutate$/i, '修改 Git 远程仓库配置'],
  [/^git_config_mutate$/i, '修改全局/系统级 Git 配置'],
  [/^git_dangerous_flag$/i, '含可执行外部程序的 Git 参数 (-c / --exec-path)'],
  [/^(?:npm|pnpm|yarn|bun)_blocked_subcommand:publish$/i, '发布软件包到远程 Registry'],
  [/^(?:npm|pnpm|yarn|bun)_dangerous_script:(.+)$/i, (_, s) => `执行高风险脚本 (${s})`],
  [/^gh_blocked_subcommand:(.+)$/i, (_, sub) => `高风险 GitHub CLI 操作 (gh ${sub})`],
  [/^gh_blocked_action:(.+)$/i, (_, act) => `高风险 GitHub CLI 写入/删除操作 (gh ${act.replace(/_/g, ' ')})`],
  [/^gh_api_mutating$/i, '发送写入类 GitHub API 请求 (gh api 非只读方法或含请求体)'],
  [/^ps_control_flow:(.+)$/i, (_, kw) => `PowerShell 控制流语句含非只读操作 (${kw})`],
  [/^ps_dotnet_non_readonly:(.+)$/i, (_, m) => `调用非只读 .NET 方法 (${m}，可能改动环境或文件)`],
  [/^ps_mutating_cmdlet:(.+)$/i, (_, c) => `调用变更/写入类 PowerShell 命令 (${c})`],
  [/^ps_mutating_method:(.+)$/i, (_, m) => `调用写入/删除类对象方法 (.${m})`],
  [/^ps_file_redirection:(.*)$/i, (_, r) => `包含文件写入重定向 (${r || '>'})`],
  [/^file_redirection$/i, '包含文件写入重定向 (> / >>)'],
  [/^ps_http_mutating$/i, '发送写入类 HTTP 请求 (POST/PUT/DELETE 或写文件)'],
  [/^http_mutating:(.+)$/i, (_, h) => `发送写入类 HTTP 请求 (${h})`],
  [/^ps_env_mutation$/i, '修改环境变量 ($env:...)'],
  [/^ps_blocked_command:(.+)$/i, (_, c) => `脚本内含高危或写入命令 (${c})`],
  [/^ps_mutating_cli$/i, '脚本内含写操作 CLI 子命令'],
  [/^ps_invokes_runtime$/i, '多行脚本内嵌调用 Python/Node（需人工核对）'],
  [/^ps_invokes_local_executable$/i, '多行脚本调用本地可执行文件或脚本'],
  [/^ps_new_object$/i, '通过 New-Object 创建 .NET 对象（可能产生外部副作用）'],
  [/^ps_dynamic_call$/i, '使用动态调用运算符 (& $var)'],
  [/^(?:script_content_)?py_os_mutation$/i, 'Python 代码包含删除/重命名/修改文件或 os.system 调用'],
  [/^(?:script_content_)?py_shutil_mutation$/i, 'Python 代码包含 shutil 删除/移动/复制操作'],
  [/^(?:script_content_)?py_pathlib_mutation$/i, 'Python 代码包含 pathlib 写入或删除文件操作'],
  [/^(?:script_content_)?py_file_write_open$/i, 'Python 代码以写入/追加模式打开文件 (open)'],
  [/^(?:script_content_)?py_env_mutation$/i, 'Python 代码修改环境变量'],
  [/^(?:script_content_)?py_privileged_module$/i, 'Python 代码引用注册表/底层或远程连接模块'],
  [/^(?:script_content_)?py_dynamic_eval$/i, 'Python 代码包含动态执行 (eval/exec/compile)'],
  [/^(?:script_content_)?py_network_call$/i, 'Python 代码发起网络请求'],
  [/^(?:script_content_)?py_http_mutating$/i, 'Python 代码发送写入类 HTTP 请求'],
  [/^(?:script_content_)?py_archive_write$/i, 'Python 代码写入压缩包文件'],
  [/^(?:script_content_)?py_subprocess_shell_true$/i, 'Python 子进程启用了 shell=True'],
  [/^(?:script_content_)?py_subprocess_.*$/i, 'Python 子进程调用了非只读或未验证的外部命令'],
  [/^(?:script_content_)?node_fs_mutation$/i, 'Node.js 代码包含文件系统写入或删除操作'],
  [/^(?:script_content_)?node_child_process$/i, 'Node.js 代码调用子进程执行外部命令'],
  [/^(?:script_content_)?node_dynamic_eval$/i, 'Node.js 代码包含动态执行 (eval/Function)'],
  [/^(?:script_content_)?node_network_call$/i, 'Node.js 代码发起网络请求'],
  [/^(?:script_content_)?sensitive_path$/i, '涉及敏感凭据或系统关键路径 (.ssh/.aws/.env/密钥/config.json/System32)'],
  [/^system_protected_path$/i, '写入系统或 Antigravity 配置受保护目录 (Windows/Program Files/.gemini/config)'],
  [/^file_policy_write_blocked$/i, '当前外部文件策略 (readonly_only) 禁止自动合并写入操作'],
  [/^strict_mode_file_write$/i, '保守模式下禁止自动合并工作区外文件写入'],
  [/^mcp_high_risk_tool:(.+)$/i, (_, t) => `高危/破坏性或外部副作用 MCP 工具 (${t})`],
  [/^mcp_run_checks_empty$/i, 'MCP run_checks 缺少待执行的命令列表'],
  [/^mcp_run_checks_blocked:(.+)$/i, (_, inner) => `MCP run_checks 内含高危命令：${describeBlockedReasonZh(inner)}`],
  [/^mcp_verify_blocked:(.+)$/i, (_, inner) => `MCP apply_edits 的 verify 命令未通过安全校验：${describeBlockedReasonZh(inner)}`],
  [/^strict_mode_mcp_write:(.+)$/i, (_, t) => `保守模式下非只读 MCP 工具 (${t})`],
  [/^missing_mcp_server$/i, '无法识别 MCP 服务名称'],
  [/^missing_path$/i, '缺少目标文件路径'],
  [/^nested_shell:(.+)$/i, (_, sh) => `嵌套子壳执行 (${sh})`],
  [/^command_substitution$/i, '包含命令替换 $(...)'],
  [/^subexpression_array$/i, '包含子表达式数组 @(...)'],
  [/^here_string$/i, "包含多行字符串块 (@'...'@ / @\"...\"@)"],
  [/^process_substitution$/i, '包含进程替换 <(...) / >(...)'],
  [/^backtick_substitution$/i, '包含反引号命令替换'],
  [/^dotnet_static_call$/i, '包含 .NET 静态方法调用'],
  [/^unbalanced_quotes$/i, '引号未闭合，无法安全解析'],
  [/^unbalanced_braces$/i, '花括号未闭合，无法安全解析'],
  [/^variable_assignment$/i, '包含变量赋值语句'],
  [/^never_auto_approve:(.+)$/i, (_, p) => `命中自定义禁止自动放行规则 (${p})`],
  [/^strict_mode_(.+)$/i, (_, d) => `保守模式下非只读操作 (${d})`],
];

const GIT_SUB_ZH = {
  status: '查看仓库状态',
  diff: '查看代码差异',
  log: '查看提交历史',
  show: '查看提交详情',
  branch: '查看分支信息',
  tag: '查看标签信息',
  add: '暂存改动文件',
  commit: '本地提交代码',
  fetch: '拉取远程更新',
  pull: '拉取并合并远程分支',
  checkout: '切换分支或文件',
  switch: '切换分支',
  merge: '合并分支',
  stash: '暂存或恢复工作区改动',
  'rev-parse': '解析 Git 引用信息',
  'ls-files': '列出跟踪文件',
  grep: '搜索仓库内容',
  blame: '查看逐行修改记录',
  worktree: '查看/管理工作树',
};

const PS_CMDLET_ZH = {
  'get-content': '读取文件内容',
  'get-childitem': '列出目录文件',
  'select-string': '文本内容搜索',
  'test-path': '检查路径是否存在',
  'get-location': '获取当前路径',
  'write-output': '输出文本信息',
  'write-host': '打印终端信息',
  'get-date': '获取系统时间',
  'get-process': '查看系统进程',
  'get-service': '查看系统服务',
  'get-psdrive': '查看磁盘与驱动器空间',
  'set-content': '写入文件内容',
  'add-content': '追加文件内容',
  'new-item': '新建文件或目录',
  'copy-item': '复制文件或目录',
  'move-item': '移动文件或目录',
  'rename-item': '重命名文件或目录',
  'if-readonly': '只读条件判断 (if)',
};

/**
 * Translate an internal blockedReason into concise Chinese.
 */
export function describeBlockedReasonZh(reason) {
  const r = String(reason || 'unknown');
  for (const [re, label] of BLOCK_REASON_LABELS) {
    const m = r.match(re);
    if (m) {
      return typeof label === 'function' ? label(...m) : label;
    }
  }
  return `未通过静态安全校验 (${r})`;
}

/**
 * Translate a single signature key into a concise Chinese description.
 */
export function describeSignatureZh(sig) {
  const s = String(sig || '');
  if (s === 'auto:readonly:python-inline') return '只读 Python 内联查询脚本';
  if (s === 'auto:readonly:node-inline') return '只读 Node.js 内联查询脚本';
  if (s === 'auto:readonly:ps-command') return '只读 PowerShell 命令行查询';
  if (s === 'auto:readonly:ps-script') return '只读多行 PowerShell 检查脚本';
  if (s === 'auto:readonly:script') return '已验证为只读的本地脚本';

  if (s.startsWith('cmd:git:')) {
    const sub = s.slice('cmd:git:'.length);
    return GIT_SUB_ZH[sub] ? `Git ${GIT_SUB_ZH[sub]} (git ${sub})` : `Git 操作 (git ${sub})`;
  }
  if (s === 'cmd:git') return 'Git 常规操作';

  const pmRun = s.match(/^cmd:(npm|pnpm|yarn|bun):run:(.+)$/);
  if (pmRun) return `运行 ${pmRun[1]} 脚本 (${pmRun[2]})`;

  const pmSub = s.match(/^cmd:(npm|pnpm|yarn|bun):(.+)$/);
  if (pmSub) {
    const verbMap = {
      test: '运行测试',
      install: '安装依赖',
      add: '添加依赖',
      ci: '按锁文件安装依赖',
      build: '执行构建',
      lint: '运行代码检查',
      ls: '查看依赖树',
      list: '查看依赖树',
      audit: '安全依赖审计',
    };
    const zh = verbMap[pmSub[2]] || pmSub[2];
    return `${pmSub[1]} ${zh} (${pmSub[1]} ${pmSub[2]})`;
  }

  if (s.startsWith('cmd:ps:')) {
    const cmdlet = s.slice('cmd:ps:'.length);
    return PS_CMDLET_ZH[cmdlet] ? `PowerShell ${PS_CMDLET_ZH[cmdlet]} (${cmdlet})` : `PowerShell 命令 (${cmdlet})`;
  }

  const pyMod = s.match(/^cmd:python:-m:(.+)$/);
  if (pyMod) return `运行 Python 模块 (python -m ${pyMod[1]})`;

  if (s === 'cmd:node:--test') return '运行 Node.js 单元测试 (node --test)';

  const scriptMatch = s.match(/^cmd:([a-z0-9]+):script:(.+)$/);
  if (scriptMatch) {
    const base = path.basename(scriptMatch[2]);
    return `使用 ${scriptMatch[1]} 运行脚本 (${base})`;
  }
  if (s.startsWith('cmd:script:')) {
    return `运行本地脚本 (${path.basename(s.slice('cmd:script:'.length))})`;
  }
  if (s.startsWith('cmd:http:')) {
    return '只读 HTTP GET 请求';
  }
  if (s.startsWith('cmd:other:')) {
    return `执行命令 (${s.slice('cmd:other:'.length)})`;
  }
  if (s.startsWith('cmd:')) {
    const rest = s.slice(4).replace(/:/g, ' ');
    return `执行命令 (${rest})`;
  }

  const crossFileMatch = s.match(/^file:read-cross:(.+)$/);
  if (crossFileMatch) {
    const pat = crossFileMatch[1];
    const shortPat = pat.length > 52 ? `...${pat.slice(-49)}` : pat;
    return `跨仓库读取同类文件 (${shortPat})`;
  }

  const fileMatch = s.match(/^file:(read|write|read_file|write_file|edit_file):(.+)$/);
  if (fileMatch) {
    const kind = fileMatch[1];
    const dir = fileMatch[2];
    const actionZh =
      kind === 'read' || kind === 'read_file'
        ? '读取'
        : kind === 'edit_file'
          ? '编辑'
          : '写入/编辑';
    const shortDir = dir.length > 48 ? `...${dir.slice(-45)}` : dir;
    return `${actionZh}工作区外目录文件 (${shortDir})`;
  }

  if (s === 'mcp:agy-win-sandbox/sandbox_exec:offline') {
    return 'Sandboxie 离线内核沙箱执行（仅工作区可写）';
  }
  if (s === 'mcp:agy-win-sandbox/sandbox_exec:network') {
    return 'Sandboxie 联网沙箱执行（需人工确认）';
  }
  if (s === 'mcp:agy-win-sandbox/sandbox_exec:external') {
    return 'Sandboxie 沙箱执行（工作区外目录）';
  }
  if (s.startsWith('mcp:')) {
    const target = s.slice(4);
    if (target.endsWith('/*')) {
      return `调用 MCP 服务工具 (${target})`;
    }
    return `调用 MCP 工具 (${target})`;
  }

  return s;
}

export function describeSignaturesZh(signatures) {
  if (!Array.isArray(signatures) || signatures.length === 0) return '未知操作';
  return signatures.map(describeSignatureZh).join(' + ');
}

export function describeScopeZh(scope, ttlMinutes = 120, hasWorkspace = true) {
  if (scope === 'global') return '全局有效';
  if (scope === 'workspace') {
    const ttlLabel = ttlMinutes % 60 === 0 ? `${ttlMinutes / 60}小时` : `${ttlMinutes}分钟`;
    return hasWorkspace ? `本项目 ${ttlLabel}` : '本会话';
  }
  return '本会话';
}

export function describeSourceZh(source) {
  if (source === 'win10_auto_readonly') return 'Win10 只读校验';
  if (source === 'semantic_review') return 'AI 语义审查';
  if (source === 'persistent') return '常驻白名单';
  if (source === 'persistent_subtree') return '常驻白名单(上级目录)';
  if (source === 'workspace') return '本项目已学习';
  if (source === 'workspace_subtree') return '本项目已学习(上级目录)';
  if (source === 'workspace_cross_repo') return '本项目已学习(跨仓库同类)';
  if (source === 'session') return '本会话已学习';
  if (source === 'session_subtree') return '本会话已学习(上级目录)';
  if (source === 'session_cross_repo') return '本会话已学习(跨仓库同类)';
  if (source === 'global') return '全局已学习';
  if (source === 'global_subtree') return '全局已学习(上级目录)';
  if (source === 'global_cross_repo') return '全局已学习(跨仓库同类)';
  return source || '已授权';
}

/**
 * Build concise, high-contrast Chinese reason strings for each PreToolUse outcome.
 * Set `withBadge: false` for plain-text audit log entries.
 */
export function buildDecisionReasonZh(kind, info = {}, { withBadge = true } = {}) {
  const b = (icon) => (withBadge ? `${icon} ` : '');
  if (kind === 'blocked_guard') {
    const risk = describeBlockedReasonZh(info.blockedReason);
    const aiSuffix = info.aiNote ? ` ｜ 语义提示：${info.aiNote}` : '';
    return `${b('🔴')}高危拦截 ｜ ${risk}${aiSuffix} ｜ 不自动学习，请仔细核对`;
  }
  if (kind === 'force_ask') {
    const desc = describeSignaturesZh(info.signatures);
    return `${b('🔒')}强制审核 ｜ ${desc} ｜ 规则：${info.rule}`;
  }
  if (kind === 'auto_readonly') {
    const desc = describeSignaturesZh(info.signatures);
    return `${b('🟢')}自动放行 ｜ 安全只读/测试：${desc}`;
  }
  if (kind === 'semantic_readonly') {
    const note = info.aiNote || describeSignaturesZh(info.signatures);
    return `${b('🤖')}语义放行 ｜ 安全只读：${note}`;
  }
  if (kind === 'semantic_reversible') {
    const note = info.aiNote || describeSignaturesZh(info.signatures);
    const snapText = info.snapshotId ? ` ｜ 已建快照 ${info.snapshotId.slice(-8)}` : '';
    return `${b('🤖')}语义放行 ｜ 可逆工作区操作：${note}${snapText}`;
  }
  if (kind === 'auto_learned') {
    const desc = describeSignaturesZh(info.signatures);
    const sources = [...new Set((info.sources || []).map(describeSourceZh))].join('/');
    const snapText = info.snapshotId ? ` ｜ 已建快照 ${info.snapshotId.slice(-8)}` : '';
    return `${b('🟢')}相似放行 ｜ ${desc} ｜ ${sources}${snapText}`;
  }
  if (kind === 'first_confirm') {
    const desc = describeSignaturesZh(info.signatures);
    const scopeText = describeScopeZh(info.scope, info.ttlMinutes, info.hasWorkspace);
    let learnText = '通过后同类自动放行';
    if (info.anchorKind === 'repo') {
      learnText = '通过后按仓库根目录自动放行只读';
    } else if (info.anchorKind === 'tool_root') {
      learnText = '通过后按工具根目录自动放行只读';
    } else if (info.anchorKind === 'project') {
      learnText = '通过后按项目根目录自动放行只读';
    }
    if (info.willPromoteCrossSig) {
      const crossPat = String(info.willPromoteCrossSig).replace(/^file:read-cross:/, '');
      const shortCross = crossPat.length > 42 ? `...${crossPat.slice(-39)}` : crossPat;
      learnText = `${learnText}，并学习跨仓库同类只读 (${shortCross})`;
    }
    const aiSuffix = info.aiNote ? ` ｜ 语义提示：${info.aiNote}` : '';
    const suffix = info.learnFromApprovals ? ` ｜ ${learnText}（${scopeText}）` : '';
    return `${b('🟡')}首次确认 ｜ ${desc}${aiSuffix}${suffix}`;
  }
  return '';
}
