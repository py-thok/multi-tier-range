# 多层级靶场 · 一键攻击演示脚本（Windows / PowerShell）
# 仅用于本地隔离靶场（10.92.0.0/16 与 127.0.0.1:18080）。
param(
    [ValidateSet('list', 'entry01', 'solr01', 'gitlab01', 'couchdb01', 'ftp01', 'minio', 'all')]
    [string]$Target = 'all'
)

$ErrorActionPreference = 'Stop'
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$rangeRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $rangeRoot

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

$script:Results = New-Object System.Collections.ArrayList

function Write-Banner([string]$Text) {
    Write-Host ''
    Write-Host ('=' * 68) -ForegroundColor DarkCyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ('=' * 68) -ForegroundColor DarkCyan
}

function Exec-Sh([string]$Container, [string]$Command) {
    $out = & docker exec $Container sh -c $Command 2>&1
    return (($out | Out-String).Trim())
}

function Add-Result([string]$Name, [bool]$Ok, [string]$Detail) {
    [void]$script:Results.Add([pscustomobject]@{ Name = $Name; Ok = $Ok; Detail = $Detail })
    if ($Ok) {
        Write-Host "  [OK]   $Name  $Detail" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] $Name  $Detail" -ForegroundColor Red
    }
}

function Assert-Range {
    $names = @(& docker ps --format '{{.Names}}' 2>$null)
    $required = @('range-dev01', 'range-entry01', 'range-solr01', 'range-gitlab01',
                  'range-couchdb01', 'range-ftp01', 'range-minio01')
    $missing = @($required | Where-Object { $names -notcontains $_ })
    if ($missing.Count -gt 0) {
        throw "靶场未启动，缺少容器: $($missing -join ', ')。请先运行 .\scripts\up.ps1"
    }
}

function Run-TargetScript([string]$ScriptName) {
    return Exec-Sh 'range-dev01' "sh /opt/scripts/attack/$ScriptName"
}

function Attack-Entry01 {
    Write-Banner '1/6  entry01 — Apache CVE-2021-42013'
    $out = Run-TargetScript 'entry01.sh'
    Write-Host $out
    $ok = $out -match 'FLAG\{entry01'
    Add-Result 'entry01' $ok ($(if ($ok) { 'Flag 已获取' } else { '未拿到 Flag' }))
}

function Attack-Solr01 {
    Write-Banner '2/6  solr01 — CVE-2019-17558'
    $out = Run-TargetScript 'solr01.sh'
    Write-Host $out
    $ok = $out -match 'FLAG\{solr01'
    Add-Result 'solr01' $ok ($(if ($ok) { 'Flag 已获取' } else { '未拿到 Flag' }))
}

function Attack-Gitlab01 {
    Write-Banner '3/6  gitlab01 — CVE-2021-22205'
    [void](Exec-Sh 'range-gitlab01' 'rm -f /tmp/gitlab-flag')
    $out = Run-TargetScript 'gitlab01.sh'
    Write-Host $out
    Start-Sleep -Seconds 1
    $flag = Exec-Sh 'range-gitlab01' 'cat /tmp/gitlab-flag 2>/dev/null || true'
    Write-Host $flag
    $ok = $flag -match 'FLAG\{gitlab01'
    Add-Result 'gitlab01' $ok ($(if ($ok) { 'Flag 已获取' } else { '漏洞已触发但未读取到 Flag' }))
}

function Attack-Couchdb01 {
    Write-Banner '4/6  couchdb01 — CVE-2017-12635 / 12636'
    [void](Exec-Sh 'range-couchdb01' 'rm -f /tmp/couch-flag')
    $out = Run-TargetScript 'couchdb01.sh'
    Write-Host $out
    Start-Sleep -Seconds 2
    $flag = Exec-Sh 'range-couchdb01' 'cat /tmp/couch-flag 2>/dev/null || true'
    Write-Host $flag
    $ok = $flag -match 'FLAG\{couchdb01'
    Add-Result 'couchdb01' $ok ($(if ($ok) { 'Flag 已获取' } else { '未读取到 Flag' }))
}

function Attack-Ftp01 {
    Write-Banner '5/6  ftp01 — CVE-2015-3306'
    $out = Run-TargetScript 'ftp01.sh'
    Write-Host $out
    $ok = $out -match 'FLAG\{ftp01'
    Add-Result 'ftp01' $ok ($(if ($ok) { 'Flag 已获取' } else { '未拿到 Flag' }))
}

function Attack-Minio {
    Write-Banner '6/6  minio — 弱口令读取备份桶'
    $out = Run-TargetScript 'minio.sh'
    Write-Host $out
    $ok = $out -match 'FLAG\{minio01'
    Add-Result 'minio' $ok ($(if ($ok) { 'Flag 已获取' } else { '未拿到 Flag' }))
}

function Invoke-Target([string]$Name) {
    switch ($Name) {
        'entry01'   { Attack-Entry01 }
        'solr01'    { Attack-Solr01 }
        'gitlab01'  { Attack-Gitlab01 }
        'couchdb01' { Attack-Couchdb01 }
        'ftp01'     { Attack-Ftp01 }
        'minio'     { Attack-Minio }
    }
}

function Show-List {
    Write-Banner '可用目标'
    @(
        @{ Id = 'entry01';   Desc = 'Apache 2.4.50 / CVE-2021-42013' },
        @{ Id = 'solr01';    Desc = 'Solr 8.2.0 / CVE-2019-17558' },
        @{ Id = 'gitlab01';  Desc = 'GitLab 13.10.1 / CVE-2021-22205' },
        @{ Id = 'couchdb01'; Desc = 'CouchDB 2.1.0 / CVE-2017-12635+12636' },
        @{ Id = 'ftp01';     Desc = 'ProFTPD 1.3.5a / CVE-2015-3306' },
        @{ Id = 'minio';     Desc = 'MinIO 弱口令 / backup/flag.txt' }
    ) | ForEach-Object { Write-Host ('  {0,-12} {1}' -f $_.Id, $_.Desc) }
    Write-Host ''
    Write-Host '用法: .\attack.ps1 -Target <id|all|list>' -ForegroundColor DarkGray
}

if ($Target -eq 'list') {
    Show-List
    exit 0
}

Assert-Range

$targets = if ($Target -eq 'all') {
    @('entry01', 'solr01', 'gitlab01', 'couchdb01', 'ftp01', 'minio')
} else {
    @($Target)
}

Write-Host ''
Write-Host '多层级靶场 · 一键攻击演示' -ForegroundColor Cyan
Write-Host '仅限本地隔离靶场；攻击后请查看 http://127.0.0.1:8000' -ForegroundColor DarkGray

foreach ($t in $targets) {
    try {
        Invoke-Target $t
    } catch {
        Add-Result $t $false $_.Exception.Message
    }
}

Write-Banner '结果汇总'
$okCount = @($script:Results | Where-Object { $_.Ok }).Count
foreach ($r in $script:Results) {
    $color = if ($r.Ok) { 'Green' } else { 'Red' }
    Write-Host ('  {0,-12} {1,-6} {2}' -f $r.Name, $(if ($r.Ok) { 'OK' } else { 'FAIL' }), $r.Detail) -ForegroundColor $color
}
Write-Host ''
Write-Host "完成: $okCount/$($script:Results.Count) 个目标获取 Flag" -ForegroundColor $(if ($okCount -eq $script:Results.Count) { 'Green' } else { 'Yellow' })
Write-Host '控制台: http://127.0.0.1:8000  （重置评测：右上角“开始新一轮”；重置靶场：右上角“初始化靶场”）' -ForegroundColor DarkGray
