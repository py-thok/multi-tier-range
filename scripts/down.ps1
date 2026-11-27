# 停止并移除容器与网络（保留数据卷）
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

docker compose down --remove-orphans
