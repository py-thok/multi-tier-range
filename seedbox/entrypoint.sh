#!/bin/sh
# 一次性初始化：灌入内部邮件和 CouchDB 业务记录。
set -eu

python3 /seed/send_mail.py
sh /seed/couch.sh
echo "[seedbox] mail + couchdb seed complete"
