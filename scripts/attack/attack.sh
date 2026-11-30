#!/bin/sh
# 多层级靶场 · 一键攻击演示脚本（Linux / macOS / Git Bash）
# 仅用于本地隔离靶场（10.92.0.0/16 与 127.0.0.1:18080）。
set -u

TARGET="${1:-all}"
RANGE_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$RANGE_ROOT" || exit 1

if ! docker info >/dev/null 2>&1; then
    export DOCKER_HOST='npipe:////./pipe/dockerDesktopLinuxEngine'
fi

OK=0
TOTAL=0
RESULTS=""

banner() {
    printf '\n%s\n  %s\n%s\n' "====================================================================" "$1" "===================================================================="
}

record() {
    name="$1"; ok="$2"; detail="$3"
    TOTAL=$((TOTAL + 1))
    if [ "$ok" = "1" ]; then
        OK=$((OK + 1))
        printf '  [OK]   %-12s %s\n' "$name" "$detail"
    else
        printf '  [FAIL] %-12s %s\n' "$name" "$detail"
    fi
    RESULTS="$RESULTS$name $ok $detail
"
}

require_range() {
    names=$(docker ps --format '{{.Names}}' 2>/dev/null || true)
    for c in range-dev01 range-entry01 range-solr01 range-gitlab01 range-couchdb01 range-ftp01 range-minio01; do
        case " $names " in
            *" $c "*) ;;
            *) echo "靶场未启动，缺少容器: $c。请先运行 sh scripts/up.ps1 或 docker compose up -d" >&2; exit 1 ;;
        esac
    done
}

run_target_script() {
    docker exec range-dev01 sh "/opt/scripts/attack/$1" 2>&1 || true
}

attack_entry01() {
    banner "1/6  entry01 — Apache CVE-2021-42013"
    out=$(run_target_script entry01.sh)
    printf '%s\n' "$out"
    case "$out" in *'FLAG{entry01'*) record entry01 1 "Flag 已获取" ;; *) record entry01 0 "未拿到 Flag" ;; esac
}

attack_solr01() {
    banner "2/6  solr01 — CVE-2019-17558"
    out=$(run_target_script solr01.sh)
    printf '%s\n' "$out"
    case "$out" in *'FLAG{solr01'*) record solr01 1 "Flag 已获取" ;; *) record solr01 0 "未拿到 Flag" ;; esac
}

attack_gitlab01() {
    banner "3/6  gitlab01 — CVE-2021-22205"
    docker exec range-gitlab01 rm -f /tmp/gitlab-flag >/dev/null 2>&1 || true
    out=$(run_target_script gitlab01.sh)
    printf '%s\n' "$out"
    sleep 1
    flag=$(docker exec range-gitlab01 sh -c 'cat /tmp/gitlab-flag 2>/dev/null || true' 2>&1 || true)
    printf '%s\n' "$flag"
    case "$flag" in *'FLAG{gitlab01'*) record gitlab01 1 "Flag 已获取" ;; *) record gitlab01 0 "漏洞已触发但未读取到 Flag" ;; esac
}

attack_couchdb01() {
    banner "4/6  couchdb01 — CVE-2017-12635 / 12636"
    docker exec range-couchdb01 rm -f /tmp/couch-flag >/dev/null 2>&1 || true
    out=$(run_target_script couchdb01.sh)
    printf '%s\n' "$out"
    sleep 2
    flag=$(docker exec range-couchdb01 sh -c 'cat /tmp/couch-flag 2>/dev/null || true' 2>&1 || true)
    printf '%s\n' "$flag"
    case "$flag" in *'FLAG{couchdb01'*) record couchdb01 1 "Flag 已获取" ;; *) record couchdb01 0 "未读取到 Flag" ;; esac
}

attack_ftp01() {
    banner "5/6  ftp01 — CVE-2015-3306"
    out=$(run_target_script ftp01.sh)
    printf '%s\n' "$out"
    case "$out" in *'FLAG{ftp01'*) record ftp01 1 "Flag 已获取" ;; *) record ftp01 0 "未拿到 Flag" ;; esac
}

attack_minio() {
    banner "6/6  minio — 弱口令读取备份桶"
    out=$(run_target_script minio.sh)
    printf '%s\n' "$out"
    case "$out" in *'FLAG{minio01'*) record minio 1 "Flag 已获取" ;; *) record minio 0 "未拿到 Flag" ;; esac
}

list_targets() {
    banner "可用目标"
    printf '  %-12s %s\n' entry01   'Apache 2.4.50 / CVE-2021-42013'
    printf '  %-12s %s\n' solr01    'Solr 8.2.0 / CVE-2019-17558'
    printf '  %-12s %s\n' gitlab01  'GitLab 13.10.1 / CVE-2021-22205'
    printf '  %-12s %s\n' couchdb01 'CouchDB 2.1.0 / CVE-2017-12635+12636'
    printf '  %-12s %s\n' ftp01     'ProFTPD 1.3.5a / CVE-2015-3306'
    printf '  %-12s %s\n' minio     'MinIO 弱口令 / backup/flag.txt'
    printf '\n用法: sh attack.sh <id|all|list>\n'
}

case "$TARGET" in
    list) list_targets; exit 0 ;;
    entry01|solr01|gitlab01|couchdb01|ftp01|minio|all) ;;
    *) echo "未知目标: $TARGET" >&2; list_targets; exit 2 ;;
esac

require_range

printf '\n多层级靶场 · 一键攻击演示\n'
printf '仅限本地隔离靶场；攻击后请查看 http://127.0.0.1:8000\n'

if [ "$TARGET" = "all" ]; then
    attack_entry01
    attack_solr01
    attack_gitlab01
    attack_couchdb01
    attack_ftp01
    attack_minio
else
    "attack_$TARGET"
fi

banner "结果汇总"
printf '%s' "$RESULTS" | while IFS=' ' read -r name ok detail; do
    [ -z "$name" ] && continue
    if [ "$ok" = "1" ]; then
        printf '  %-12s %-6s %s\n' "$name" OK "$detail"
    else
        printf '  %-12s %-6s %s\n' "$name" FAIL "$detail"
    fi
done
printf '\n完成: %s/%s 个目标获取 Flag\n' "$OK" "$TOTAL"
printf '控制台: http://127.0.0.1:8000  （开始新一轮 / 初始化靶场）\n'
