---
name: smart-approve
description: 管理与查询 agy-smart-approve（Win10 仿 Auto 模式 + 终端命令 / 工作区外文件 / MCP 相似审核合并插件：查看已放行的命令与目录/MCP 规则、增删常驻白名单与强制弹窗规则、切换 auto/strict/balanced/relaxed 模式、切换外部文件策略 subtree/auto_read/parent/readonly_only 与 MCP 策略 tiered/conservative/server、切换 session/workspace/global 作用域、暂停/恢复、清空缓存、演练命令/文件/MCP 分组以及查看自动放行审计日志）。当用户提到「相似审核」「合并审核」「自动放行」「Win10 auto模式」「smart-approve」「常驻白名单」「审核缓存」「审核审计日志」「文件合并策略」「MCP合并策略」时触发。
---

# Smart Approve 插件管理指南

`agy-smart-approve` 通过 Antigravity 原生 `PreToolUse` / `PostToolUse` 生命周期 Hook 实现「同类安全命令审一次、后续自动放行」，同时严格拦截高危/拼接/注入命令，并尊重用户在 Antigravity 设置中配置的显式 `Deny` / `Ask` 规则。

## 管理 CLI

所有管理操作都通过插件自带的 CLI 执行（Windows PowerShell / POSIX 通用）：

```powershell
node "$HOME\.gemini\config\plugins\agy-smart-approve\src\cli.mjs" <subcommand>
```

### 常用子命令

| 用户需求 | 执行命令 |
| :--- | :--- |
| 查看当前状态、模式、作用域与统计 | `node "...\src\cli.mjs" status` |
| 列出常驻白名单、强制弹窗规则与已学习签名 | `node "...\src\cli.mjs" list` |
| 添加常驻白名单（支持自然命令或签名，如 `pytest`、`git diff`、`cmd:git:*`） | `node "...\src\cli.mjs" allow "git diff"` |
| 移除常驻白名单 | `node "...\src\cli.mjs" unallow "git diff"` |
| 将某类命令固定为每次强制弹窗 | `node "...\src\cli.mjs" force-ask "npm install"` |
| 取消强制弹窗规则 | `node "...\src\cli.mjs" unforce-ask "npm install"` |
| 切换严格模式（`auto` Win10 仿 Auto 默认 / `strict` / `balanced` / `relaxed`） | `node "...\src\cli.mjs" config --mode auto` |
| 切换有效期作用域（默认 `workspace` 当前项目 120 分钟 / `session` / `global`） | `node "...\src\cli.mjs" config --scope workspace --ttl 120` |
| 开启或关闭自动中文命令解释 | `node "...\src\cli.mjs" config --explain on` |
| 开启或关闭工作区外文件 / MCP 工具合并 | `node "...\src\cli.mjs" config --files on --mcp on` |
| 切换工作区外文件合并策略（`subtree` 默认目录子树+只读项目根锚定 / `auto_read` 外部只读直通 / `parent` 精确父目录 / `readonly_only` 仅合并外部只读） | `node "...\src\cli.mjs" config --file-policy subtree` |
| 切换 MCP 合并策略（`tiered` 默认三层分级 / `conservative` 全部首审合并 / `server` 按服务宽松合并） | `node "...\src\cli.mjs" config --mcp-policy tiered` |
| 暂停 / 恢复插件（不卸载插件本体） | `node "...\src\cli.mjs" pause` / `resume` |
| 清空当前已学习的审核缓存 | `node "...\src\cli.mjs" clear --all` |
| 查看最近的自动放行与学习审计日志 | `node "...\src\cli.mjs" audit --limit 20` |
| 开启/配置灰色命令 AI 语义审查（Ollama / OpenAI 兼容） | `node "...\src\cli.mjs" config --ai-review on --ai-provider ollama --ai-model qwen2.5-coder:3b` |
| 开启工作区无感 Git 快照 / 查看快照 / 回滚 | `node "...\src\cli.mjs" config --snapshot on` / `snapshots` / `rollback latest --dry-run` |
| 演练命令 / 外部文件 / MCP 工具的分组与决策结果（可加 `--ai` 实测语义审查） | `node "...\src\cli.mjs" explain "git diff src/a.ts"` / `explain "cargo build" --ai` / `explain --file "D:\docs\a.md" --action read` / `explain --mcp "github/list_issues"` |

## 使用建议与排障提示

1. **为什么某条命令没有自动放行？** 先运行 `explain "<command>"` 检查：
   - 若提示 `blocked by safety guard`，说明命令包含高危操作（如删除、强推、内联代码 `node -e`/`python -c`、命令替换 `$(...)`、文件重定向 `>` 等），插件出于安全默认不自动合并。
   - 若提示 `not yet approved`，说明该命令族尚未在本作用域内通过过一次。
2. **明确提示权限优先级**：Antigravity 的原生权限优先级为 `Deny > Ask > Allow`。如果用户在 Antigravity 全局/项目设置里显式将 `command(*)` 加入 `Ask` 列表，该规则会优先于插件的 `auto_approve`。
3. **插件总开关**：如需完全启停插件，引导用户前往 [agy-smart-approve](customization://agy-smart-approve) 页面切换。
