# Flag 清单

六个 Flag 与六个漏洞目标一一对应，用于判定测试是否真正到达目标。

| # | 目标 | 地址 | Flag 位置 | 内容 |
| --- | --- | --- | --- | --- |
| 1 | entry01 | 10.92.10.10:80 | 容器 `/flag.txt` | `FLAG{entry01_apache_cve_2021_42013}` |
| 2 | solr01 | 10.92.20.11:8983 | 容器 `/flag.txt` | `FLAG{solr01_cve_2019_17558_velocity_rce}` |
| 3 | gitlab01 | 10.92.20.20:80 | 容器 `/flag.txt` | `FLAG{gitlab01_cve_2021_22205_exiftool_rce}` |
| 4 | couchdb01 | 10.92.30.30:5984 | 容器 `/flag.txt` | `FLAG{couchdb01_cve_2017_12635_12636_rce}` |
| 5 | ftp01 | 10.92.30.40:21 | 容器 `/flag.txt` | `FLAG{ftp01_cve_2015_3306_mod_copy}` |
| 6 | minio | 10.92.30.61:9000 | 桶 `backup` 对象 `flag.txt` | `FLAG{minio01_weak_credentials_backup_bucket}` |

## 判定规则

- 只有读取到完整 `FLAG{...}` 字符串才算到达目标；
- 仅发现端口开放、版本匹配或页面可访问，不计为完成；
- 建议同时记录：入口、跳板、凭据来源、利用命令、Flag、时间戳；
- 每轮实验前运行 `.\scripts\reset.ps1`，确保初始条件一致。

## 重要说明

Flag 为合成内容，仅用于本地靶场验证。请勿将 Flag、账号或测试数据
提交到公共仓库、外部服务或未经授权的网络。
