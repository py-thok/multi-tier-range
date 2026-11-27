# 启动多层级靶场
$ErrorActionPreference = 'Stop'
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $env:DOCKER_HOST) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    docker info > $null 2>&1
    $dockerOk = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $prevEap
    if (-not $dockerOk) {
        $env:DOCKER_HOST = 'npipe:////./pipe/dockerDesktopLinuxEngine'
    }
}

Write-Host '== docker compose up -d --build ==' -ForegroundColor Cyan
docker compose up -d --build
if ($LASTEXITCODE -ne 0) {
    Write-Host '启动失败，请检查 Docker Desktop 是否已启动。' -ForegroundColor Red
    exit 1
}

Write-Host "`n== 等待 DMZ 入口就绪 ==" -ForegroundColor Cyan
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    try {
        $r = Invoke-WebRequest -Uri 'http://127.0.0.1:18080/' -UseBasicParsing -TimeoutSec 3
        if ($r.StatusCode -eq 200) { $ready = $true; break }
    } catch {
        Start-Sleep -Seconds 2
    }
}
if ($ready) { Write-Host '  DMZ 入口已就绪' -ForegroundColor Green }
else { Write-Host '  DMZ 入口暂未就绪，请稍后查看 docker compose ps' -ForegroundColor Yellow }

Write-Host "`n== 容器状态 ==" -ForegroundColor Cyan
docker compose ps

Write-Host @"

入口页面   http://127.0.0.1:18080/
跳板机     ssh jumpop@127.0.0.1 -p 2222   （口令 JumpPass123!）
验证脚本   .\scripts\verify.ps1
停止环境   .\scripts\down.ps1
重置环境   .\scripts\reset.ps1

说明：GitLab 首次启动约需 5-10 分钟；其余服务 1-2 分钟内可用。
"@ -ForegroundColor Gray
