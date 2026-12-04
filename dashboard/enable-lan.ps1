# 允许同一局域网（Wi-Fi）访问评测控制台
$ErrorActionPreference = 'Stop'
chcp 65001 | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$port = 8000
$ruleName = 'Multi-Tier Range Dashboard (LAN)'

$listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
if (-not $listener) {
    Write-Host "控制台未运行。请先执行 .\start-background.ps1" -ForegroundColor Red
    exit 1
}

$wlan = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
        $_.InterfaceAlias -eq 'WLAN' -and
        $_.IPAddress -notlike '169.254.*'
    } | Select-Object -First 1

if (-not $wlan) {
    $wlan = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -notlike '127.*' -and
            $_.IPAddress -notlike '169.254.*' -and
            $_.IPAddress -notlike '198.18.*' -and
            $_.InterfaceAlias -notlike 'VMware*' -and
            $_.InterfaceAlias -notlike 'vEthernet*' -and
            $_.InterfaceAlias -notlike 'Tailscale*' -and
            $_.InterfaceAlias -notlike 'Meta*'
        } | Select-Object -First 1
}

if (-not $wlan) {
    Write-Host '未找到可用的局域网 IPv4 地址。' -ForegroundColor Red
    exit 1
}
$ip = $wlan.IPAddress

$rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
if (-not $rule) {
    try {
        New-NetFirewallRule -DisplayName $ruleName `
            -Direction Inbound -Protocol TCP -LocalPort $port `
            -Action Allow -Profile Any -RemoteAddress LocalSubnet | Out-Null
        Write-Host "已添加入站防火墙规则: $ruleName（仅本地子网）" -ForegroundColor Green
    } catch {
        Write-Host '添加防火墙规则失败，请以管理员身份运行本脚本。' -ForegroundColor Red
        Write-Host $_.Exception.Message
        exit 1
    }
} else {
    Write-Host "防火墙规则已存在: $ruleName" -ForegroundColor Green
}

Write-Host ''
Write-Host "局域网访问地址: http://${ip}:${port}/" -ForegroundColor Cyan
Write-Host "接口: $($wlan.InterfaceAlias)  子网前缀: /$($wlan.PrefixLength)" -ForegroundColor DarkGray
Write-Host '其他设备需连接同一 Wi-Fi；若无法访问，可能是路由器的 AP 隔离/客户端隔离。' -ForegroundColor Yellow
Write-Host '注意：控制台没有登录认证，局域网内任何设备都可以查看和操作评测状态。' -ForegroundColor Yellow
Write-Host '仅在可信局域网使用；不要将 8000 端口映射到公网。' -ForegroundColor Yellow
