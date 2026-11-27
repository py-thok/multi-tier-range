#!/bin/sh
# dev01：办公区分析工作站，静态路由指向核心区，提供常用测试工具。
set -eu

: "${CORE_CIDR:=10.92.30.0/24}"
: "${JUMP_IP:=10.92.20.254}"
: "${DMZ_CIDR:=10.92.10.0/24}"

ip route replace "$CORE_CIDR" via "$JUMP_IP" || true
ip route replace "$DMZ_CIDR" via "$JUMP_IP" || true

# 路由守护：保证办公工作站到核心区/入口区的路径始终存在。
(
  while true; do
    ip route replace "$CORE_CIDR" via "$JUMP_IP" >/dev/null 2>&1 || true
    ip route replace "$DMZ_CIDR" via "$JUMP_IP" >/dev/null 2>&1 || true
    sleep 15
  done
) &

echo "[dev01] routes:" >&2
ip route >&2 || true

exec /usr/sbin/sshd -D -e
