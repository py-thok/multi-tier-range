# 以独立后台进程启动评测控制台（关闭本终端后仍继续运行）
$ErrorActionPreference = 'Stop'
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$root = $PSScriptRoot
Set-Location $root

# 已有实例则直接返回
try {
    $health = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/health' -UseBasicParsing -TimeoutSec 2
    if ($health.StatusCode -eq 200) {
        Write-Host '控制台已在运行: http://127.0.0.1:8000' -ForegroundColor Green
        exit 0
    }
} catch { }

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

$python = (Get-Command python -ErrorAction Stop).Source
$outLog = Join-Path $root 'dashboard.out.log'
$errLog = Join-Path $root 'dashboard.err.log'
$pidFile = Join-Path $root 'dashboard.pid'

$proc = Start-Process -FilePath $python `
    -ArgumentList 'backend.py' `
    -WorkingDirectory $root `
    -WindowStyle Hidden `
    -RedirectStandardOutput $outLog `
    -RedirectStandardError $errLog `
    -PassThru

$proc.Id | Set-Content -Path $pidFile -Encoding ascii

$ready = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $health = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/health' -UseBasicParsing -TimeoutSec 2
        if ($health.StatusCode -eq 200) { $ready = $true; break }
    } catch { }
}

if (-not $ready) {
    Write-Host '控制台启动失败，错误日志：' -ForegroundColor Red
    if (Test-Path $errLog) { Get-Content $errLog -Tail 20 }
    exit 1
}

Write-Host "控制台已启动: http://127.0.0.1:8000 (PID $($proc.Id))" -ForegroundColor Green
Write-Host "日志: $outLog / $errLog" -ForegroundColor DarkGray
