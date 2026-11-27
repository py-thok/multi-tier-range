Corp 对象存储集群（minio01 - minio04）

- S3 端点：http://minio01.corp.local:9000
- 控制台：http://minio01.corp.local:9001
- public 桶：匿名只读，存放公告与共享资料
- backup 桶：仅运维账号可读写，存放数据库与代码仓库备份

注意：根账号口令由 DevOps 统一轮换，禁止写入代码仓库。
