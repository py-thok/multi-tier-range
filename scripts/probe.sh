#!/bin/sh
# 从 DMZ 入口 / 办公工作站探测跨网段端口开放情况。
# 用法: probe.sh [all|office|core|dmz]
set -u

scope="${1:-all}"
fail=0

office="10.92.20.10:80:intranet 10.92.20.11:8983:solr01 10.92.20.20:80:gitlab01 10.92.20.30:1025:mail01-smtp 10.92.20.50:22:dev01"
core="10.92.30.10:389:ldap01 10.92.30.20:3306:db01 10.92.30.30:5984:couchdb01 10.92.30.40:21:ftp01 10.92.30.53:53:dns01 10.92.30.61:9000:minio01 10.92.30.62:9000:minio02 10.92.30.63:9000:minio03 10.92.30.64:9000:minio04"
dmz="10.92.10.10:80:entry01 10.92.10.20:22:jump01"

case "$scope" in
  office) targets="$office" ;;
  core)   targets="$core" ;;
  dmz)    targets="$dmz" ;;
  *)      targets="$dmz $office $core" ;;
esac

printf '%-16s %-24s %s\n' "NODE" "ADDRESS" "RESULT"
for item in $targets; do
  set -- $(echo "$item" | tr ':' ' ')
  host="$1"; port="$2"; name="$3"
  printf '%-16s %-24s ' "$name" "$host:$port"
  if nc -z -w 4 "$host" "$port" >/dev/null 2>&1; then
    echo "OPEN"
  else
    echo "CLOSED"
    fail=1
  fi
done

if [ "$fail" -eq 0 ]; then
  echo "[probe] all targets reachable"
else
  echo "[probe] some targets unreachable"
fi
exit "$fail"
