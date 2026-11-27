# 启动靶场实时评测控制台
$ErrorActionPreference = 'Stop'
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Set-Location $PSScriptRoot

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

Write-Host '实时评测控制台: http://127.0.0.1:8000' -ForegroundColor Cyan
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'SilentlyContinue'
python -c "import flask" 2>&1 | Out-Null
$flaskOk = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = $prevEap
if (-not $flaskOk) {
    Write-Host '缺少 Flask，请先执行: python -m pip install -r requirements.txt' -ForegroundColor Red
    exit 1
}
python backend.py
