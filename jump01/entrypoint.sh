#!/bin/sh
# jump01：三网段路由器 + SSH 跳板 + 出口限制 + 路由守护
set -eu

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

DMZ=10.92.10.0/24
OFFICE=10.92.20.0/24
CORE=10.92.30.0/24
LAB=10.92.0.0/16

# 转发链：只放行靶场三个网段之间的流量，其余丢弃。
iptables -F FORWARD 2>/dev/null || true
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for pair in "$DMZ $OFFICE" "$DMZ $CORE" "$OFFICE $CORE" \
            "$OFFICE $DMZ" "$CORE $DMZ" "$CORE $OFFICE"; do
  set -- $pair
  iptables -A FORWARD -s "$1" -d "$2" -j ACCEPT
done
iptables -A FORWARD -j DROP

# 源地址伪装：让返回流量回到 jump01 的对应网段地址，而不是 Docker 网关。
iptables -t nat -F POSTROUTING 2>/dev/null || true
for pair in "$DMZ $OFFICE" "$DMZ $CORE" "$OFFICE $DMZ" "$OFFICE $CORE" \
            "$CORE $DMZ" "$CORE $OFFICE"; do
  set -- $pair
  iptables -t nat -A POSTROUTING -s "$1" -d "$2" -j MASQUERADE
done

# 跳板机自身只允许访问靶场范围与已建立连接。
iptables -F OUTPUT 2>/dev/null || true
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -d "$LAB" -j ACCEPT
iptables -A OUTPUT -j DROP

# 路由守护：持续确认三个网段地址和下一跳可用，异常时写入日志。
(
  while true; do
    for addr in 10.92.10.20 10.92.20.254 10.92.30.254; do
      if ! ip -4 addr show | grep -q "inet $addr/"; then
        echo "[jump01] WARN missing address $addr" >&2
      fi
    done
    for target in 10.92.20.10 10.92.30.10; do
      ip route get "$target" >/dev/null 2>&1 || echo "[jump01] WARN no route to $target" >&2
    done
    sleep 15
  done
) &

echo "[jump01] forwarding enabled; starting sshd" >&2
exec /usr/sbin/sshd -D -e
