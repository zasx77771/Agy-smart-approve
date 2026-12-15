<#
.SYNOPSIS
  Install or update the agy-win-sandbox companion plugin into Antigravity's global plugins directory.
#>
$ErrorActionPreference = 'Stop'

$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path $HOME '.gemini\config\plugins\agy-win-sandbox'

if (-not (Test-Path 'C:\Program Files\Sandboxie-Plus\Start.exe')) {
  Write-Warning 'Sandboxie-Plus was not found at C:\Program Files\Sandboxie-Plus\Start.exe. Install it via: winget install --id Sandboxie.Plus --exact'
}

New-Item -ItemType Directory -Force -Path $dst | Out-Null

foreach ($item in @('plugin.json', 'mcp_config.json', 'rules', 'src', 'tests')) {
  $srcPath = Join-Path $src $item
  if (Test-Path $srcPath) {
    Copy-Item -Path $srcPath -Destination $dst -Recurse -Force
  }
}

Write-Host "Installed agy-win-sandbox companion plugin to $dst."
Write-Host "Restart or start a new turn in Antigravity for the MCP server and routing rules to load."
