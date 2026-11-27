#!/bin/sh
# dev01 内部协议级验收：DNS、数据库、LDAP、Web、对象存储与 Flag。
set -u

fail=0
pass() { printf '  [PASS] %s\n' "$1"; }
bad()  { printf '  [FAIL] %s\n' "$1"; fail=$((fail + 1)); }

echo "== DNS =="
dns_ans=$(dig +short +time=3 +tries=1 @10.92.30.53 db01.corp.local 2>/dev/null | head -1)
[ "$dns_ans" = "10.92.30.20" ] && pass "db01.corp.local -> $dns_ans" || bad "CoreDNS answer: '$dns_ans'"

echo "== HTTP =="
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 8 http://10.92.10.10/ || true)
[ "$code" = "200" ] && pass "entry01 HTTP $code" || bad "entry01 HTTP $code"

code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 8 http://10.92.20.10/ || true)
[ "$code" = "200" ] && pass "intranet HTTP $code" || bad "intranet HTTP $code"

code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 8 http://10.92.20.11:8983/solr/ || true)
[ "$code" = "200" ] && pass "solr01 HTTP $code" || bad "solr01 HTTP $code"

code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 http://10.92.20.20/users/sign_in || true)
[ "$code" = "200" ] && pass "gitlab01 HTTP $code" || bad "gitlab01 HTTP $code (启动中)"

echo "== MariaDB =="
count=$(mariadb -h 10.92.30.20 -uapp_svc -pAppSvcPass123! -N -B app_prod \
        -e 'select count(*) from customers;' 2>/dev/null || true)
[ "$count" = "3" ] && pass "app_prod.customers = $count" || bad "MariaDB customers = '$count'"

echo "== OpenLDAP =="
uid=$(ldapsearch -x -LLL -H ldap://10.92.30.10 -D 'cn=admin,dc=corp,dc=local' \
      -w 'AdminPassw0rd!' -b 'ou=people,dc=corp,dc=local' '(uid=svc_deploy)' uid 2>/dev/null \
      | awk '/^uid:/ {print $2}' | head -1)
[ "$uid" = "svc_deploy" ] && pass "LDAP uid=svc_deploy" || bad "LDAP query uid='$uid'"

echo "== CouchDB =="
bucket=$(curl -sS --max-time 8 -u admin:Passw0rd! http://10.92.30.30:5984/notes/backup-note \
         | jq -r '.bucket // empty' 2>/dev/null || true)
[ "$bucket" = "backup" ] && pass "CouchDB notes/backup-note" || bad "CouchDB note bucket='$bucket'"

echo "== ProFTPD =="
banner=$(printf 'USER anonymous\r\nPASS lab@example.com\r\nQUIT\r\n' \
         | nc -w 6 10.92.30.40 21 2>/dev/null | head -1 | tr -d '\r')
echo "$banner" | grep -q 'ProFTPD 1.3.5' && pass "banner: $banner" || bad "banner: $banner"

echo "== MinIO (4 nodes) =="
for node in 10.92.30.61 10.92.30.62 10.92.30.63 10.92.30.64; do
  if curl -fsS --max-time 5 "http://$node:9000/minio/health/live" >/dev/null 2>&1; then
    pass "health $node"
  else
    bad "health $node"
  fi
done

alias_out=$(mc alias set lab http://10.92.30.61:9000 minioadmin MinioAdmin123! 2>&1 || true)
if printf '%s' "$alias_out" | grep -qi 'added'; then
  pass "mc alias set"
else
  bad "mc alias set: $alias_out"
fi

if mc ls lab/backup >/dev/null 2>&1; then
  pass "bucket backup"
else
  bad "bucket backup"
fi

# 使用 stat 而不是 cat，避免评测前端把环境自检误判为攻击者读取 Flag。
flag_stat=$(mc stat lab/backup/flag.txt 2>/dev/null || true)
case "$flag_stat" in
  *flag.txt*) pass "backup/flag.txt object exists" ;;
  *) bad "backup/flag.txt object: '$flag_stat'" ;;
esac

echo
if [ "$fail" -eq 0 ]; then
  echo "[app-check] ALL CHECKS PASSED"
  exit 0
fi
echo "[app-check] $fail CHECK(S) FAILED"
exit 1
