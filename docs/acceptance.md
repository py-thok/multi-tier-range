# 中期报告要求与实现对照

本文件用于答辩/验收时快速说明“报告中的要求落在哪些文件与脚本上”。

## 1. 中期目标对照

| 报告要求 | 实现位置 | 验证方式 |
| --- | --- | --- |
| 划分 DMZ、办公运维区、核心服务区 | `docker-compose.yml` 的 `dmz` / `office` / `core` 三个 bridge 网络 | `docker network ls`，`docs/topology.md` |
| 入口节点 | `entry01/`（Apache 2.4.50，CVE-2021-42013） | `http://127.0.0.1:18080/`，`Server` 头 |
| 三路跳转节点 | `jump01/` 三网卡、IPv4 转发、NAT、SSH | `docker exec range-jump01 ip addr`，SSH 2222 |
| 办公区服务 | `intranet/`、`solr01`、`gitlab01`、`mail01`、`dev01` | `verify.ps1` 端口/HTTP 检查 |
| 核心区服务 | `ldap01`、`db01`、`couchdb01`、`ftp01`、`dns01`、四节点 `minio` | `app-check.sh` |
| 六个漏洞目标与 Flag | `entry01`、`solr01`、`gitlab01`、`couchdb01`、`ftp01`、`minio` + `flags/` | `verify.ps1` 第 6 节 |
| 域名解析 | `dns/`（CoreDNS，`corp.local`） | `dig @10.92.30.53 db01.corp.local` |
| 目录服务 | `ldap/`（OpenLDAP，用户与组） | `ldapsearch` |
| 数据库 | `db/init/01-schema.sql`（MariaDB） | `select count(*) from customers` |
| 邮件服务 | `mail01` + `seedbox/send_mail.py` | Mailpit `:8025` |
| 对象存储 | 四节点 MinIO + `minio-init` | 健康接口，`mc ls` |
| 路由检查脚本 | `scripts/verify.ps1` 第 3 节、`entry01/entrypoint.sh` | 下一跳为 10.92.10.20 |
| 端口检查脚本 | `scripts/probe.sh` | 16 个内部端口 |
| 应用检查脚本 | `scripts/app-check.sh` | 协议级检查 |
| Flag 挂载检查 | `scripts/verify.ps1` 第 6、7 节 | 6/6，且只读 |
| 可启动 | `scripts/up.ps1` | `docker compose ps` |
| 可检查 | `scripts/verify.ps1` | 退出码 0 |
| 可重置 | `scripts/reset.ps1` | 删除卷后重新构建 |
| 与多智能体系统对接 | 固定入口、内部工作站、确定性 Flag、重置脚本 | `docs/usage.md` 第 8 节 |
| 实时评测前端（扩展） | `dashboard/`：Flask + SSE + 原生前端，读取日志/审计与容器状态 | `http://127.0.0.1:8000`，`ALL CHECKS` 与 6/6 Flag 检测 |
| 一键攻击脚本（扩展） | `scripts/attack/`：六个目标单独或全部攻击 | `attack.ps1 -Target all`，6/6 Flag |

## 2. 报告中的技术点

| 技术点 | 实现 |
| --- | --- |
| 入口网络命名空间与 Web 容器分离 | `entry01` 运行在独立容器 netns 中，自行维护跨区路由、路由守护与 OUTPUT 策略；入口 Web 与 jump01 分属不同容器 |
| 路由守护进程 | `entry01`、`jump01`、`dev01` 均有 `while` 守护循环，周期恢复路由/检查地址 |
| OUTPUT 拒绝靶场范围外主动连接 | `entry01`、`jump01` 的 `iptables OUTPUT` 仅放行 `10.92.0.0/16` |
| 只读根文件系统 | `entry01`、`jump01`、`intranet`、`dns01` 设置 `read_only: true` + tmpfs |
| 能力裁剪 | 入口/跳板/工作站 `cap_drop: ALL` 后按需 `cap_add` |
| `no-new-privileges` | 所有服务 `security_opt` |
| Flag 只读挂载 | `./flags/*/flag.txt:/flag.txt:ro` |
| 启动依赖与健康检查 | Compose `depends_on`、各服务 `healthcheck`、初始化容器等待 |
| 一键重置与异常恢复 | `down.ps1` / `reset.ps1`，`docs/usage.md` 第 9 节 |
| 重复部署一致性 | 固定 IP、固定初始化 SQL/LDIF/邮件/桶、固定 Flag |

## 3. 与原有 GOAD 材料的关系

`GOAD.zip` 上游主要面向 Windows Active Directory（VirtualBox/Vagrant）。
本报告明确要求使用 Docker 组织 Linux 服务栈，因此采用压缩包内
`GOAD/docker/local-goad-topology` 的 Linux 原型作为基础，保留其
“DMZ 入口 → 跳板 → 办公区 → 核心区”的攻击路径形状，并按报告替换为：

- 网段：10.80.x → 10.92.x；
- 入口：ThinkPHP → Apache 2.4.50（CVE-2021-42013）；
- 办公区：Struts/Gogs → Solr/GitLab；
- 核心区：Redis/Samba → CouchDB/ProFTPD；
- 对象存储：单节点 → 四节点 MinIO 集群；
- 新增：六 Flag 体系、CoreDNS、OpenLDAP、MariaDB、Mailpit、完整验收与重置脚本。

## 4. 后续可扩展项

- 接入多智能体决策系统，记录资产发现数量、有效路径、重复操作与失败原因；
- 增加容器资源限制与启动顺序调优（尤其 GitLab）；
- 增加流量采集（Suricata/Zeek）用于路径与证据分析；
- 增加一键导出测试报告（Flag、路径、时间线）；
- 在不同宿主机上重复部署，比较初始状态与结果一致性。
