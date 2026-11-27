#!/bin/sh
# 原生 Linux Docker 的可选兼容脚本。
#
# Docker 默认会在 DOCKER-ISOLATION-STAGE-2 中丢弃不同 bridge 网络之间的转发流量。
# 本靶场让 jump01 作为三网段路由器，因此需要放行三个靶场 bridge 之间的转发。
# Docker Desktop（本项目当前验证环境）不需要执行本脚本；在原生 Linux 上如果
# 发现 entry01 能访问办公区但无法访问核心区，请以 root 在 Docker 宿主机执行：
#
#   sudo sh scripts/netfix.sh
#
# 该脚本只放行 10.92.10.0/24、10.92.20.0/24、10.92.30.0/24 三个网段之间的转发，
# 不改变其他 Docker 网络的隔离策略。
set -eu

if ! command -v iptables >/dev/null 2>&1; then
  echo "iptables not found; run this on the Docker host" >&2
  exit 1
fi

if ! iptables -L DOCKER-ISOLATION-STAGE-2 -n >/dev/null 2>&1; then
  echo "DOCKER-ISOLATION-STAGE-2 not present; no action needed"
  exit 0
fi

find_bridge() {
  ip -4 -o addr show | awk -v target="$1" '$4 == target {print $2; exit}'
}

DMZ=$(find_bridge "10.92.10.1/24")
OFFICE=$(find_bridge "10.92.20.1/24")
CORE=$(find_bridge "10.92.30.1/24")

if [ -z "$DMZ" ] || [ -z "$OFFICE" ] || [ -z "$CORE" ]; then
  echo "lab bridges not found; start the range first (docker compose up -d)" >&2
  exit 1
fi

echo "bridges: dmz=$DMZ office=$OFFICE core=$CORE"

for pair in "$DMZ $OFFICE" "$DMZ $CORE" "$OFFICE $DMZ" "$OFFICE $CORE" \
            "$CORE $DMZ" "$CORE $OFFICE"; do
  set -- $pair
  if ! iptables -C DOCKER-ISOLATION-STAGE-2 -i "$1" -o "$2" -j RETURN 2>/dev/null; then
    iptables -I DOCKER-ISOLATION-STAGE-2 1 -i "$1" -o "$2" -j RETURN
    echo "allow $1 -> $2"
  fi
done

echo "done; cross-bridge forwarding for 10.92.0.0/16 is allowed"
