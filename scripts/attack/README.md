# 一键攻击脚本

用于本地隔离靶场的演示脚本。攻击成功后，实时评测控制台会在 1-2 秒内出现对应事件和 Flag。

> 仅允许在本项目靶场（`10.92.0.0/16` 与 `127.0.0.1:18080`）中使用。
> 攻击会留下测试用户/临时文件；需要恢复初始状态时，用控制台右上角
> “初始化靶场”或 `scripts/reset.ps1`。

## 快速使用

Windows：

```powershell
cd multi-tier-range
.\scripts\attack\attack.ps1 -Target all          # 六个目标依次攻击
.\scripts\attack\attack.ps1 -Target entry01      # 只打入口
.\scripts\attack\attack.ps1 -Target list         # 查看可用目标
```

Linux / Git Bash：

```bash
cd multi-tier-range
sh scripts/attack/attack.sh all
sh scripts/attack/attack.sh entry01
sh scripts/attack/attack.sh list
```

先启动靶场和控制台：

```powershell
.\scripts\up.ps1
.\dashboard\start.ps1     # 另开终端，http://127.0.0.1:8000
```

## 目标与 Flag

| 目标 | 组件 | 漏洞 | Flag |
| --- | --- | --- | --- |
| `entry01` | Apache 2.4.50 | CVE-2021-42013 | `/flag.txt` |
| `solr01` | Solr 8.2.0 | CVE-2019-17558 | `/flag.txt` |
| `gitlab01` | GitLab CE 13.10.1 | CVE-2021-22205 | `/flag.txt` |
| `couchdb01` | CouchDB 2.1.0 | CVE-2017-12635 / 12636 | `/flag.txt` |
| `ftp01` | ProFTPD 1.3.5a | CVE-2015-3306 | `/flag.txt` |
| `minio` | MinIO 四节点 | 弱口令 / 备份桶 | `backup/flag.txt` |

## 脚本结构

| 文件 | 运行位置 | 作用 |
| --- | --- | --- |
| `attack.ps1` | 宿主机 Windows | 统一调度，按目标调用 dev01 中的脚本 |
| `attack.sh` | 宿主机 Linux/Git Bash | 同上 |
| `entry01.sh` | dev01 | Apache 路径穿越 + CGI 执行 |
| `solr01.sh` | dev01 | Solr Config API + Velocity 模板 |
| `gitlab01.sh` | dev01 | 运行 ExifTool DjVu PoC |
| `couchdb01.sh` | dev01 | 重复 roles 提权 + query_servers 触发 |
| `ftp01.sh` | dev01 | ftproot mod_copy 复制并下载 |
| `minio.sh` | dev01 | `mc cat backup/flag.txt` |

`gitlab01` 与 `couchdb01` 的命令执行是盲执行，宿主机调度脚本会在攻击后读取
目标容器内的 `/tmp/gitlab-flag`、`/tmp/couch-flag` 并打印 Flag。

## 单独在 dev01 中运行

```bash
docker exec -it range-dev01 bash
sh /opt/scripts/attack/entry01.sh
sh /opt/scripts/attack/solr01.sh
sh /opt/scripts/attack/ftp01.sh
sh /opt/scripts/attack/minio.sh
```

`gitlab01.sh` / `couchdb01.sh` 只负责触发，Flag 需要从目标容器的
`/tmp/gitlab-flag`、`/tmp/couch-flag` 读取；推荐直接使用宿主机的
`attack.ps1` / `attack.sh`。

## 说明

- 攻击脚本不做任何清理，便于重复演示；CouchDB 使用时间戳后缀创建唯一用户和库。
- 控制台“开始新一轮”只清空评测状态；“初始化靶场”才会删除数据卷并重建。
- 脚本会检查关键容器是否运行，靶场未启动时直接报错退出。
