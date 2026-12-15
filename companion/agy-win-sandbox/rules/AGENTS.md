# Win10 Kernel Sandbox Routing (`agy-win-sandbox`)

When `mcp_agy-win-sandbox_sandbox_sandbox_exec` is available on Windows:

1. **Prefer `sandbox_exec` for exploratory, build, test, or script commands** inside the active workspace that do not need outbound network access or host-level side effects (e.g. running project scripts, local builds, unfamiliar CLIs, or code-generation steps).
2. Always pass the active workspace root as `workspaceDir` and an absolute working directory inside it as `cwd`, and provide a concise `toolSummary`.
3. Keep `allowNetwork` omitted (`false`) by default. Only set `allowNetwork: true` when a command genuinely requires internet access (e.g. installing packages) — `agy-smart-approve` will prompt for confirmation on networked sandbox runs.
4. Keep fast read-only host queries (`git status`/`diff`, `read_file`, `agy-fast` search) or interactive/host-modifying commands (e.g. `git push`, `winget`, managing host services) on normal tools.
