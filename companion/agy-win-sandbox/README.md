# agy-win-sandbox（Win10 进阶真沙箱伴侣插件）

基于 **Sandboxie-Plus** 内核过滤驱动（`SbieDrv.sys`）的 Windows 10/11 终端沙箱 MCP 伴侣插件，零第三方 npm 依赖，专为搭配 `agy-smart-approve` 使用而设计。

## 提供的内核级硬隔离边界

- **工作区直写 + 外部写时复制（CoW）**：仅将当前工作区目录设为 `OpenFilePath`（禁止对盘符根、用户主目录、`Windows`/`Program Files`/`.gemini/config` 开放），工作区外的一切写入全部落入沙盒虚拟层，绝不改坏宿主机文件；
- **敏感目录彻底隐藏**：默认将 `.ssh`、`.aws`、`.gnupg`、`.kube`、`.docker`、`.gemini\config`、`.config\gh`、`.npmrc`、Chrome/Edge/Firefox 用户数据目录设为 `ClosedFilePath`，沙箱内完全不可见；
- **默认内核级断网**：默认跑在 `AgySandbox` 离线盒（免费原生 `ClosedFilePath=InternetAccessDevices` + `NotifyInternetAccessDenied=n` + `DropAdminRights=y` + `BlockNetworkFiles=y`），只有显式传 `allowNetwork: true` 时才切到 `AgySandboxNet` 并交由 `agy-smart-approve` 弹窗确认。

## 安装方式

1. 确保已安装 Sandboxie-Plus（`winget install --id Sandboxie.Plus --exact`）；
2. 运行伴侣安装脚本：

```powershell
.\companion\agy-win-sandbox\install-sandbox.ps1
```

3. 同步更新主插件 `agy-smart-approve`（以启用离线沙箱零弹窗联动）：

```powershell
.\install.ps1
```

重启或新开一轮 Antigravity 对话即可自动加载 `sandbox_exec`、`sandbox_status`、`sandbox_clean`。

## 运行实时隔离自检

```powershell
node --test companion/agy-win-sandbox/tests/sandboxie.test.mjs
```
