#!/bin/sh
# 等待 CouchDB 就绪并写入业务记录（使用运维账号）。
set -eu

BASE=http://couchdb01:5984
AUTH=admin:Passw0rd!

until curl -fsS -u "$AUTH" "$BASE/" >/dev/null 2>&1; do
  sleep 3
done

# CouchDB 2.x 单节点镜像不会自动创建系统库，按官方初始化流程补建。
for db in _users _replicator _global_changes; do
  curl -fsS -u "$AUTH" -X PUT "$BASE/$db" >/dev/null 2>&1 || true
done

curl -fsS -u "$AUTH" -X PUT "$BASE/notes" >/dev/null 2>&1 || true

curl -fsS -u "$AUTH" -X PUT "$BASE/notes/backup-note" \
  -H 'Content-Type: application/json' \
  -d '{
        "service": "minio",
        "cluster": "minio01-minio04",
        "endpoint": "http://10.92.30.61:9000",
        "bucket": "backup",
        "object": "flag.txt",
        "owner": "carol@corp.local",
        "note": "季度备份验收标记，仅运维账号可读"
      }' >/dev/null || true

echo "[couchdb] notes/backup-note seeded"
