<#
.SYNOPSIS
  Install or update agy-smart-approve into Antigravity's global plugins directory
  while preserving existing .data/ configuration, learned cache, and audit logs.
#>
$ErrorActionPreference = 'Stop'

$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path $HOME '.gemini\config\plugins\agy-smart-approve'

New-Item -ItemType Directory -Force -Path $dst | Out-Null

foreach ($item in @('plugin.json', 'hooks.json', 'README.md', 'LICENSE', 'assets', 'hooks', 'skills', 'src', 'tests')) {
  $srcPath = Join-Path $src $item
  if (Test-Path $srcPath) {
    Copy-Item -Path $srcPath -Destination $dst -Recurse -Force
  }
}

Write-Host "Installed agy-smart-approve to $dst (existing .data/ preserved)."
Write-Host "Restart or start a new turn in Antigravity for updated hooks/skills to take effect."
