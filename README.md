# agy-smart-approve (Smart Approve)

基于 Antigravity 官方 `PreToolUse` + `PostToolUse` 生命周期 Hook 的 **Win10 仿 Auto 模式 + 相似审核合并插件**，解决 Windows 10 无法开启原生终端沙箱/Auto 模式，以及 PowerShell / CMD 下相似命令需要逐条点击确认的痛点。

## 安装方式

要求本机已安装 Node.js（v18+，推荐 v20+），零第三方依赖：

```powershell
git clone https://github.com/zasx77771/Agy-smart-approve.git
cd Agy-smart-approve
.\install.ps1
```

安装脚本会将插件文件同步到 `~/.gemini/config/plugins/agy-smart-approve/`（自动保留已有 `.data/` 配置与日志），无需修改系统配置，Antigravity 会自动发现并在下一回合生效。

运行单元测试：

```powershell
node --test tests/command_parser.test.mjs tests/matcher.test.mjs tests/engine.test.mjs tests/script_analyzer.test.mjs tests/files_mcp.test.mjs tests/semantic_snapshot.test.mjs
```

## 工作原理

1. **首次执行某类安全命令**（例如 `git diff src/a.ts`）：
   - `PreToolUse` 解析命令行并提取结构化签名 `cmd:git:diff`，确认无高危操作或注入语法后，返回 `{"decision": "allow"}` 交由 Antigravity 正常弹窗审核。
2. **你点击允许（Allow）并执行完成**：
   - `PostToolUse` 确认命令实际已执行（非用户拒绝），将该命令族记入当前作用域（默认**当前项目 120 分钟内跨对话有效**，无活动工作区时自动回退当前会话）。
3. **自动中文命令解释**：
   - 每次 `PreToolUse` 都会自动附带中文解释（`reason` 字段及 `audit.jsonl`）：首次确认时说明命令作用与放行范围，高危拦截时直接点出具体风险点（如删文件、改环境变量、强推、写磁盘等），自动放行时说明命中来源。
3. **后续执行同类命令**（例如 `git diff src/b.ts --stat`）：
   - `PreToolUse` 命中缓存，返回官方 `"decision": "auto_approve"` 免弹窗直接放行，并写入审计日志。

> **安全边界**：本插件严格遵守 Antigravity 原生权限引擎优先级（`Deny > Ask > Allow`），不会绕过你在设置中显式配置的 `Deny` 或 `Ask` 规则。

## 安全守卫（永不自动合并）

以下情况无论何种模式均会回退到 Antigravity 正常审核：

- 命令替换与动态执行：`$(...)`、反引号替换、`iex`/`Invoke-Expression`、`eval`、`Start-Process`、.NET 静态调用 `[Type]::Method(...)`、嵌套子壳（`powershell -c/-enc`、`cmd /c`、`sh -c`）
- 内联代码执行：`node -e`、`python -c`、`ruby -e`、`perl -e`
- 文件写入重定向（`>`、`>>`；无害的 `2>&1`、`>$null`、`>/dev/null`、`>NUL` 除外）与引号不闭合命令
- 破坏性/提权/远程变更命令：`rm`/`Remove-Item`/`del`、`sudo`/`runas`/`icacls`/`reg`/`taskkill`/`Stop-Process`、`git push`/`git reset --hard`/`git clean`/`git branch -D`/`git rebase`/`git -c`、`npm publish`、`docker rm/rmi/run/exec`、`kubectl delete/apply`、`terraform apply/destroy`、`curl`/`Invoke-RestMethod` 的 `POST/PUT/DELETE/PATCH` 请求
- 复合命令（`;` / `&&` / `||` / `|`）中只要包含任意一段未放行或危险语句，整条命令回退正常弹窗

## 四档全局模式说明

- **`auto`（默认・Win10 仿 Auto 模式）**：
  - **零点击自动放行**：纯只读查询、测试/Lint/类型检查命令，以及经静态安全分析确认为纯只读的多行 PowerShell 脚本（支持 `#` 注释、`$var`、`@(...)`、`$(...)`、只读 `.NET` 查询）、只读 `python -c` / `node -e` 与 `scratch/`/工作区内只读 `.py`/`.mjs` 脚本；
  - **审一次合并同类**：可逆的本地写/构建命令（如 `git commit`、`npm run build`、`npm install`）首次弹窗，通过后同类自动放行；
  - **高危硬兜底弹窗**：凡含文件删除、磁盘/注册表/环境变量写入、`git push`/`reset --hard`、提权、网络 POST/DELETE、未知 `subprocess`/`shell=True`、敏感路径访问等，一律交回 Antigravity 正常弹窗确认。
- **`balanced`**：关闭零点击静态只读放行，所有安全命令均按「工具 + 子命令 / PowerShell Cmdlet」审一次后合并同类。
- **`strict`（保守）**：仅对只读查询、测试、Lint、类型检查类命令启用审一次合并同类，写操作与构建命令仍每次询问。
- **`relaxed`（宽松）**：按主命令维度合并常规非高危子命令，仍保留全部高危/注入硬兜底。

## 工作区外文件合并策略（`--file-policy`，默认开启 `files=on`）

工作区内文件与当前对话产物目录（`artifactDirectoryPath`）**零干扰透传**，绝不触发额外弹窗。仅对工作区外文件启用以下 4 档可选策略，并内置凭据/密钥（`.ssh` / `.aws` / `.env` / `*.pem` / `*.key` / `credentials.json` / `config.json` / `mcp_config.json`）与系统/配置目录（`Windows` / `Program Files` / `.gemini/config`）硬拦截：

| 策略 (`--file-policy`) | 外部读取 (`read_file`) | 外部写入/编辑 (`write_file` / `edit_file`) | 适用场景 |
| :--- | :--- | :--- | :--- |
| **`subtree`（默认）** | 首次确认时自动锚定到最近的仓库/项目/工具根（`.git` / `package.json` / `settings.gradle*` / 非敏感 `~/.<tool>` 等），同父容器下跨 2 个不同仓库确认读取同一相对路径文件后自动学习跨仓库同类只读（如 `D:\projects\*\package.json`） | 首次确认目录后，同目录及子目录自动放行（读写严格隔离、写入不做向上锚定与跨仓提升） | 跨仓阅读/协作编辑，安全与流畅兼顾（禁止盘符根/用户主目录级联） |
| **`auto_read`** | `auto` 模式下非敏感外部文件零点击放行 | 首次确认目录后，同目录及子目录自动放行 | 频繁查阅外部源码与文档库 |
| **`parent`** | 仅精确同父目录合并（不跨子目录） | `write_file` 与 `edit_file` 分开、仅精确同父目录合并 | 希望严格把控每个子目录边界 |
| **`readonly_only`** | 仅精确同父目录合并（不跨子目录） | 永不自动合并，每次均弹窗确认 | 只信任外部读取，外部写入一律人工把关 |

## MCP 工具分级与合并策略（`--mcp-policy`，默认开启 `mcp=on`）

覆盖 `call_mcp_tool`、急切工具 `mcp_<server>_<tool>`（支持含下划线的服务名如 `agy-fast_fast`）以及 `list_resources` / `read_resource`：

| 策略 (`--mcp-policy`) | 只读 MCP (`list/get/read/search/batch_search/...`) | 常规写 MCP (`create/update/edit/apply_edits/publish_artifact/...`) | 高危 MCP (`delete/drop/send/charge/deploy/share/exec/dsh_run/...`) |
| :--- | :--- | :--- | :--- |
| **`tiered`（默认）** | `auto` 模式下零点击自动放行 | 按 `server/tool` 首次确认后合并同类 | 硬拦截不自动学习，卡片显示中文风险说明 |
| **`conservative`** | 首次确认后按 `server/tool` 合并 | 首次确认后按 `server/tool` 合并 | 硬拦截不自动学习 |
| **`server`** | `auto` 模式下零点击自动放行 | 按 `server/*` 服务级合并 | 硬拦截不自动学习 |

- **深度穿透校验**：调用 `agy-fast` 的 `run_checks` 时自动拆解并逐条校验内部 `commands`（全只读/测试直通，含高危命令直接拦截）；调用 `apply_edits` / `batch_search` / `read_slices` / `quick_outline` 时自动检测敏感路径及 `verify` 命令安全性。

## 可选进阶增强（默认关闭，零第三方依赖）

### 1. 灰色命令语义审查（`--ai-review on`）
- 仅在「静态快路径（已学习/只读直通）」和「高危硬拦截（删除/提权/强推/敏感路径/网络外发/`forceAsk`）」之外的**灰色命令**上触发，快路径 0 网络开销；
- 使用 Node 18+ 原生 `fetch`，同时支持 **本地 Ollama**（默认 `http://127.0.0.1:11434`，推荐 `qwen2.5-coder:3b` / `7b`，自带 `keep_alive` 保活）与 **任意 OpenAI 兼容极速 API**；
- 严格 `AbortController` 限时（默认 `3000ms`），超时/报错/低置信度一律 **fail-safe 回退正常弹窗**，并将模型给出的中文风险提示附带到审批卡片上；
- 默认仅允许对确认纯只读的灰色命令放行；开启 `--ai-allow-write on` 后，还可对确认安全可逆且限定在工作区内的写/构建命令自动放行。

### 2. 工作区无感 Git 快照与一键回滚（`--snapshot on`）
- 执行工作区内写/构建类终端命令前，后台自动运行 `git stash create` 生成游离 commit 快照并记录到 `.data/snapshots.json`，**不改动当前工作区、不污染 `git stash list`**；
- 支持 `snapshots` 查看历史快照，以及 `rollback [latest|<id>] [--dry-run] [--force]` 一键还原（回滚前会自动再留存一份备份快照）。

## 常用 CLI 管理命令

```powershell
# 查看状态（含文件策略与 MCP 策略）
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" status

# 查看已学习的命令族、目录、MCP 工具与规则
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" list

# 添加常驻白名单 / 强制每次询问黑名单（支持 cmd: / file: / mcp:）
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" allow "git diff"
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" force-ask "mcp:gmail/*"

# 切换外部文件策略与 MCP 策略
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" config --file-policy auto_read --mcp-policy tiered
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" config --scope workspace --ttl 120 --files on --mcp on

# 演练命令 / 外部文件 / MCP 工具的分组与决策结果
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" explain "git log -n 5 | Select-Object -First 3"
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" explain --file "D:\docs\notes\a.md" --action read
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" explain --mcp "github/list_issues"

# 查看自动放行审计日志 / 清空缓存 / 暂停与恢复
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" audit --limit 20
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" clear --all
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" pause
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" resume

# 开启灰色命令语义审查（本地 Ollama 或 OpenAI 兼容 API）与实时演练
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" config --ai-review on --ai-provider ollama --ai-model qwen2.5-coder:3b
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" config --ai-review on --ai-provider openai --ai-url https://api.deepseek.com/v1 --ai-model deepseek-chat --ai-key "<KEY>"
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" explain "cargo build" --ai

# 开启工作区无感 Git 快照 / 查看快照 / 预演与一键回滚
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" config --snapshot on
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" snapshots --limit 10
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" rollback latest --dry-run
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" rollback latest
```
