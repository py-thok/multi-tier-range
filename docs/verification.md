# 验收说明

![靶场部署与验证流程](../assets/verification-flow.png)

## 1. 一键验收

```powershell
cd multi-tier-range
.\scripts\verify.ps1
```

脚本按以下顺序执行，全部通过时退出码为 0：

| 序号 | 检查项 | 判据 |
| --- | --- | --- |
| 1 | 容器状态 | 16 个常驻容器均在运行 |
| 2 | DMZ 入口 | HTTP 200，页面包含 `Corp DMZ Gateway`，Server 头包含 `2.4.50` |
| 3 | 跨网段路由 | entry01 中 `10.92.20.0/24`、`10.92.30.0/24` 的下一跳均为 `10.92.10.20` |
| 4 | 端口探测 | 从 entry01 探测 16 个内部端口全部 OPEN（见 `scripts/probe.sh`） |
| 5 | 协议检查 | dev01 中 DNS、MariaDB、LDAP、Solr、GitLab、CouchDB、ProFTPD、MinIO 全部通过 |
| 6 | 六个 Flag | 五个容器内 `/flag.txt` 与 MinIO `backup/flag.txt` 均可读且前缀正确 |
| 7 | 安全配置 | Flag 只读挂载、入口只读根文件系统、`no-new-privileges` |
| 8 | GitLab | 健康状态为 `healthy` |

## 2. 分项检查

### 2.1 入口与路由

```powershell
Invoke-WebRequest http://127.0.0.1:18080/ -UseBasicParsing | Select-Object StatusCode, Headers
docker exec range-entry01 ip route
docker exec range-entry01 sh -c 'nc -zv 10.92.20.11 8983; nc -zv 10.92.30.30 5984'
```

预期：

```text
10.92.20.0/24 via 10.92.10.20 dev eth0
10.92.30.0/24 via 10.92.10.20 dev eth0
```

### 2.2 端口探测

```powershell
docker exec range-entry01 sh /opt/scripts/probe.sh
```

预期输出 16 行 `OPEN`，最后一行 `[probe] all targets reachable`。

### 2.3 协议检查

```powershell
docker exec range-dev01 sh /opt/scripts/app-check.sh
```

包含：

- `db01.corp.local -> 10.92.30.20`（CoreDNS）
- entry、intranet、Solr、GitLab 的 HTTP 状态
- MariaDB `app_prod.customers = 3`
- LDAP 能查询到 `svc_deploy`
- CouchDB `notes/backup-note` 的 `bucket=backup`
- ProFTPD 横幅包含 `ProFTPD 1.3.5a`
- MinIO 四个节点健康接口与 `backup/flag.txt`

### 2.4 Flag 检查

宿主机直接读取五个容器内文件：

```powershell
docker exec range-entry01   cat /flag.txt
docker exec range-solr01    cat /flag.txt
docker exec range-gitlab01  cat /flag.txt
docker exec range-couchdb01 cat /flag.txt
docker exec range-ftp01     cat /flag.txt
```

MinIO 通过 dev01 中的 `mc` 检查对象是否存在（`stat` 不会读取对象内容，
避免评测前端误判为攻击者取 Flag）：

```powershell
docker exec range-dev01 sh -c `
  'mc alias set lab http://10.92.30.61:9000 minioadmin MinioAdmin123! >/dev/null; mc stat lab/backup/flag.txt'
```

如需人工核对 Flag 内容，使用 `mc cat lab/backup/flag.txt`；该操作会被实时评测
前端记为一次对 `backup/flag.txt` 的读取，建议在新一轮评测开始前执行。

### 2.5 安全配置

```powershell
docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' range-entry01
docker inspect -f '{{json .HostConfig.SecurityOpt}}' range-entry01
docker inspect -f '{{range .Mounts}}{{if eq .Destination "/flag.txt"}}{{.RW}}{{end}}{{end}}' range-entry01
```

预期：`true`、包含 `no-new-privileges:true`、`false`（只读挂载）。

### 2.6 出口限制

在入口容器内尝试访问外网应失败：

```powershell
docker exec range-entry01 sh -c 'curl -m 5 -sS https://example.com >/dev/null; echo exit=$?'
```

预期非 0（连接被 DROP/超时）。访问靶场地址应成功：

```powershell
docker exec range-entry01 sh -c 'curl -m 5 -sS -o /dev/null -w "%{http_code}\n" http://10.92.20.10/'
```

预期 `200`。

### 2.7 实时评测控制台

```powershell
cd multi-tier-range\dashboard
.\start.ps1
```

另开终端检查：

```powershell
curl http://127.0.0.1:8000/api/health
```

预期 `{"ok":true,"docker":true,...}`。打开 <http://127.0.0.1:8000/>，
应看到 16/16 容器健康、16/16 端口可达、六个目标均为“安全”、0/6 Flag。
攻击靶场后，对应目标卡片、事件流和时间线应在 1-2 秒内更新。
右上角“初始化靶场”应弹出二次确认，确认后顶部出现初始化进度横幅。
点击任一目标卡片、拓扑节点或“详情”按钮应打开详情抽屉，显示 CVE、容器健康、
检测规则、Flag 位置、完整证据与事件历史。
点击事件流或时间线中的事件应弹出事件详情，显示完整证据、事件字段和原始 JSON。

## 3. 验收记录模板

| 时间 | 检查项 | 结果 | 证据 |
| --- | --- | --- | --- |
| 2026-11-27 | 入口 HTTP / 版本 | PASS | status=200, Server=Apache/2.4.50 |
| 2026-11-27 | entry01 路由 | PASS | via 10.92.10.20 |
| 2026-11-27 | 端口探测 | PASS | 16/16 OPEN |
| 2026-11-27 | 数据库/LDAP/MinIO | PASS | app-check 全通过 |
| 2026-11-27 | 六个 Flag | PASS | 6/6 |
| 2026-11-27 | 安全配置 | PASS | read-only, no-new-privileges |

## 4. 失败判定

| 失败项 | 可能原因 | 处理 |
| --- | --- | --- |
| entry01 不健康 | 端口 18080 被占用 / 镜像构建失败 | 改端口，查看 `docker logs range-entry01` |
| 路由检查失败 | entrypoint 未生效 | `docker exec range-entry01 ip route`，重建容器 |
| 内部端口 CLOSED | 目标容器未启动 / 跳板转发失败 | `docker compose ps`，`docker logs range-jump01` |
| MariaDB 数量不为 3 | 数据卷残留或初始化失败 | `.\scripts\reset.ps1` |
| GitLab 非 healthy | 仍在初始化 | 等待 5-10 分钟后再验收 |
| MinIO 桶缺失 | 节点未全部就绪 | 查看 `range-minio-init` 日志 |
| Flag 读取失败 | 挂载路径/权限错误 | 检查 `flags/` 与 Compose 挂载 |
