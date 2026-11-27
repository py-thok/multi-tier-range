# 重置靶场：删除容器、网络和数据卷后重新构建启动。
# 该操作会清空数据库、GitLab 仓库、MinIO 对象等所有实验数据。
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

Write-Host '== 删除容器、网络与数据卷 ==' -ForegroundColor Yellow
docker compose down -v --remove-orphans

Write-Host '== 重新构建并启动 ==' -ForegroundColor Cyan
docker compose up -d --build

Write-Host "`n重置完成。GitLab 需要 5-10 分钟完成初始化。" -ForegroundColor Green
docker compose ps
