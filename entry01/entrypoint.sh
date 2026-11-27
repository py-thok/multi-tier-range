#!/bin/sh
# entry01 启动脚本：内网路由 + 出口限制 + 路由守护
set -eu

: "${OFFICE_CIDR:=10.92.20.0/24}"
: "${CORE_CIDR:=10.92.30.0/24}"
: "${JUMP_IP:=10.92.10.20}"
: "${LAB_CIDR:=10.92.0.0/16}"

# 所有跨网段流量必须经过 jump01，而不是 Docker 宿主机的默认网关。
ip route replace "$OFFICE_CIDR" via "$JUMP_IP" || true
ip route replace "$CORE_CIDR" via "$JUMP_IP" || true

# 出口策略：仅允许回环、已建立连接和 10.92.0.0/16 靶场范围。
# 这样即使入口被攻陷，也无法把容器当作访问互联网的跳板。
iptables -F OUTPUT 2>/dev/null || true
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -d "$LAB_CIDR" -j ACCEPT
iptables -A OUTPUT -j DROP

# 路由守护：周期性检查并恢复通往办公区/核心区的下一跳。
(
  while true; do
    ip route replace "$OFFICE_CIDR" via "$JUMP_IP" >/dev/null 2>&1 || true
    ip route replace "$CORE_CIDR" via "$JUMP_IP" >/dev/null 2>&1 || true
    sleep 15
  done
) &

echo "[entry01] routes:" >&2
ip route >&2 || true
echo "[entry01] starting httpd" >&2

exec "$@"
