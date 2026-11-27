# 多层级靶场验收脚本（宿主机侧）
# 覆盖：入口 HTTP、跨网段路由、端口探测、DNS、数据库、LDAP、MinIO、六个 Flag。
$ErrorActionPreference = 'Continue'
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

$script:fail = 0
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) {
        Write-Host "  [PASS] $name $detail" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] $name $detail" -ForegroundColor Red
        $script:fail++
    }
}

Write-Host '== 1. 容器状态 =='
$required = @(
    'range-entry01','range-jump01','range-intranet','range-solr01','range-gitlab01',
    'range-mail01','range-dev01','range-ldap01','range-db01','range-couchdb01',
    'range-ftp01','range-dns01','range-minio01','range-minio02','range-minio03','range-minio04'
)
$running = @(docker ps --format '{{.Names}}' 2>$null)
foreach ($name in $required) {
    Check "running $name" ($running -contains $name)
}

Write-Host "`n== 2. DMZ 入口 =="
try {
    $resp = Invoke-WebRequest -Uri 'http://127.0.0.1:18080/' -UseBasicParsing -TimeoutSec 10
    Check 'entry01 HTTP 200' ($resp.StatusCode -eq 200) "$($resp.StatusCode)"
    Check 'entry01 portal page' ($resp.Content -match 'Corp DMZ Gateway')
    $server = [string]$resp.Headers['Server']
    Check 'Apache 2.4.50 (CVE-2021-42013)' ($server -match '2\.4\.50') $server
} catch {
    Check 'entry01 HTTP' $false $_.Exception.Message
}

Write-Host "`n== 3. 跨网段路由（entry01 必须经 jump01）=="
$routes = (docker exec range-entry01 ip route 2>&1) -join "`n"
Check 'route 10.92.20.0/24 via 10.92.10.20' ($routes -match '10\.92\.20\.0/24 via 10\.92\.10\.20')
Check 'route 10.92.30.0/24 via 10.92.10.20' ($routes -match '10\.92\.30\.0/24 via 10\.92\.10\.20')

Write-Host "`n== 4. 从 DMZ 探测办公区/核心区端口 =="
$probe = docker exec range-entry01 sh /opt/scripts/probe.sh 2>&1
$probe | Write-Host
Check 'port probe' ($LASTEXITCODE -eq 0)

Write-Host "`n== 5. 协议级检查（dev01）=="
$app = docker exec range-dev01 sh /opt/scripts/app-check.sh 2>&1
$app | Write-Host
Check 'application checks' ($LASTEXITCODE -eq 0)

Write-Host "`n== 6. 六个 Flag 挂载/对象 =="
$flags = [ordered]@{
    'range-entry01'   = 'FLAG{entry01'
    'range-solr01'    = 'FLAG{solr01'
    'range-gitlab01'  = 'FLAG{gitlab01'
    'range-couchdb01' = 'FLAG{couchdb01'
    'range-ftp01'     = 'FLAG{ftp01'
}
foreach ($ctr in $flags.Keys) {
    $out = (docker exec $ctr cat /flag.txt 2>$null) -join ''
    Check "flag $ctr" ($out -match [regex]::Escape($flags[$ctr])) $out.Trim()
}

$minioStat = (docker exec range-dev01 sh -c 'mc alias set lab http://10.92.30.61:9000 minioadmin MinioAdmin123! >/dev/null 2>&1; mc stat lab/backup/flag.txt' 2>$null) -join ''
Check 'flag object minio backup/flag.txt' ($minioStat -match 'flag\.txt') ($minioStat -replace "`r?`n", ' ').Trim()

Write-Host "`n== 7. 关键安全配置 =="
$entryInspect = docker inspect range-entry01 2>$null | ConvertFrom-Json
$flagMount = $entryInspect[0].Mounts | Where-Object { $_.Destination -eq '/flag.txt' }
$roEntry = if ($flagMount) { $flagMount.RW } else { 'missing' }
Check 'entry01 flag mounted read-only' ($flagMount -and $flagMount.RW -eq $false) "RW=$roEntry"
$roRoot = [string]$entryInspect[0].HostConfig.ReadonlyRootfs
Check 'entry01 read-only rootfs' ($roRoot -eq 'true') "ReadonlyRootfs=$roRoot"
$nopriv = ($entryInspect[0].HostConfig.SecurityOpt -join ',')
Check 'entry01 no-new-privileges' ($nopriv -match 'no-new-privileges')

Write-Host "`n== 8. GitLab 健康状态 =="
$gitlabHealth = (docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' range-gitlab01 2>$null) -join ''
Check 'gitlab health' ($gitlabHealth -eq 'healthy') $gitlabHealth

Write-Host ''
if ($script:fail -eq 0) {
    Write-Host 'ALL CHECKS PASSED' -ForegroundColor Green
    exit 0
}
Write-Host "$($script:fail) CHECK(S) FAILED" -ForegroundColor Red
exit 1
