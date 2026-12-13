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
node --test tests/command_parser.test.mjs tests/matcher.test.mjs tests/engine.test.mjs tests/script_analyzer.test.mjs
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

## 四档模式说明

- **`auto`（默认・Win10 仿 Auto 模式）**：
  - **零点击自动放行**：纯只读查询、测试/Lint/类型检查命令，以及经静态安全分析确认为纯只读的多行 PowerShell 脚本（支持 `#` 注释、`$var`、`@(...)`、`$(...)`、只读 `.NET` 查询）、只读 `python -c` / `node -e` 与 `scratch/`/工作区内只读 `.py`/`.mjs` 脚本；
  - **审一次合并同类**：可逆的本地写/构建命令（如 `git commit`、`npm run build`、`npm install`）首次弹窗，通过后同类自动放行；
  - **高危硬兜底弹窗**：凡含文件删除、磁盘/注册表/环境变量写入、`git push`/`reset --hard`、提权、网络 POST/DELETE、未知 `subprocess`/`shell=True`、敏感路径访问等，一律交回 Antigravity 正常弹窗确认。
- **`balanced`**：关闭零点击静态只读放行，所有安全命令均按「工具 + 子命令 / PowerShell Cmdlet」审一次后合并同类。
- **`strict`（保守）**：仅对只读查询、测试、Lint、类型检查类命令启用审一次合并同类，写操作与构建命令仍每次询问。
- **`relaxed`（宽松）**：按主命令维度合并常规非高危子命令，仍保留全部高危/注入硬兜底。

## 常用 CLI 管理命令

```powershell
# 查看状态
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" status

# 查看已学习的命令族与规则
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" list

# 添加常驻白名单 / 强制每次询问黑名单
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" allow "git diff"
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" force-ask "npm install"

# 切换为按项目 2 小时有效，并开启工作区外文件同目录合并
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" config --scope workspace --ttl 120 --files on

# 演练某条命令的分组与决策结果
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" explain "git log -n 5 | Select-Object -First 3"

# 查看自动放行审计日志 / 清空缓存 / 暂停与恢复
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" audit --limit 20
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" clear --all
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" pause
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" resume
```
