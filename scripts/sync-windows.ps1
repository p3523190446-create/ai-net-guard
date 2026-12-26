<#
.SYNOPSIS
  一键同步 AI NetGuard v3.1.0 三端统一规则与白名单到 Windows Clash Verge Rev 与本地 AI NetGuard。
.USAGE
  git pull
  powershell -ExecutionPolicy Bypass -File .\scripts\sync-windows.ps1
#>

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$OverrideSrc = Join-Path $RepoRoot "clash-ai-override.js"
$CfgDir = Join-Path $env:USERPROFILE ".config\ai-net-guard"
$WhitelistSrc = Join-Path $CfgDir "allowed_nodes.json"

if (-not (Test-Path $OverrideSrc)) {
  throw "未找到 $OverrideSrc"
}
if (-not (Test-Path $WhitelistSrc)) {
  New-Item -ItemType Directory -Force -Path $CfgDir | Out-Null
  [System.IO.File]::WriteAllText($WhitelistSrc, "[]`n", (New-Object System.Text.UTF8Encoding($false)))
  Write-Host "[INFO] 已初始化空白名单文件 -> $WhitelistSrc（可在 Web UI 中导入节点白名单）" -ForegroundColor Yellow
}

# 1. 复制最新 clash-ai-override.js 到 Windows Clash Verge Rev profiles\Script.js
$ClashProfilesDir = Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev\profiles"
if (Test-Path $ClashProfilesDir) {
  $ScriptDst = Join-Path $ClashProfilesDir "Script.js"
  if (Test-Path $ScriptDst) {
    Copy-Item $ScriptDst "$ScriptDst.bak-sync" -Force
  }
  Copy-Item $OverrideSrc $ScriptDst -Force
  Write-Host "[OK] 已同步 Script.js -> $ScriptDst" -ForegroundColor Green
} else {
  Write-Warning "未找到 Clash Verge profiles 目录：$ClashProfilesDir"
}

# 2. 更新 Windows ~/.config/ai-net-guard/config.json 的 allowed_nodes_file（仅当未自定义时写入默认路径）
$CfgPath = Join-Path $CfgDir "config.json"
if (Test-Path $CfgPath) {
  $CfgObj = Get-Content $CfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
  if (-not $CfgObj.allowed_nodes_file -or -not (Test-Path $CfgObj.allowed_nodes_file)) {
    $CfgObj | Add-Member -NotePropertyName "allowed_nodes_file" -NotePropertyValue $WhitelistSrc -Force
    $CfgObj | Add-Member -NotePropertyName "strict_whitelist" -NotePropertyValue $true -Force
    $CfgJson = $CfgObj | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($CfgPath, $CfgJson + "`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "[OK] 已更新白名单路径 -> $WhitelistSrc" -ForegroundColor Green
  } else {
    Write-Host "[INFO] 保留已有白名单路径 -> $($CfgObj.allowed_nodes_file)" -ForegroundColor Cyan
  }
} else {
  Write-Warning "未找到 $CfgPath（首次启动 ai-net 时会自动使用新默认路径）"
}

# 3. 若本地 AI NetGuard (:18888) 正在运行，自动触发重编译热重载 + 解锁防封控计数
$ApiBase = "http://127.0.0.1:18888"
try {
  $null = Invoke-RestMethod -Uri "$ApiBase/api/status" -TimeoutSec 3 -Method Get
  $PoolPayload = @{ reload_mihomo = $true } | ConvertTo-Json
  $PoolRes = Invoke-RestMethod -Uri "$ApiBase/api/clash/pool" -Method Post -ContentType "application/json" -Body $PoolPayload -TimeoutSec 15
  Write-Host "[OK] 已触发 AI NetGuard 热重载：$($PoolRes.result.message)" -ForegroundColor Green

  $ResetRes = Invoke-RestMethod -Uri "$ApiBase/api/anti-ban/reset" -Method Post -TimeoutSec 5
  Write-Host "[OK] 已重置防封控计数：$($ResetRes.result.message)" -ForegroundColor Green
} catch {
  Write-Warning "未能连接本地 $ApiBase（如未启动或尚未重启新版 ai-net，请重启后打开网页点「同步脚本并热重载 Clash」）：$($_.Exception.Message)"
}

Write-Host "完成！如 Clash Verge 已打开且未连 :18888，请在订阅页面右键刷新/重启内核以加载新 Script.js。" -ForegroundColor Cyan
