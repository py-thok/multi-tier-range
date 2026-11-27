#!/usr/bin/env python3
"""向 Mailpit 灌入三封内部邮件（合成内容，仅用于靶场）。"""
import smtplib
import socket
import time
from email.message import EmailMessage
from email.utils import formatdate

HOST = "mail01"
PORT = 1025


def wait_for_smtp(timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, PORT), timeout=3):
                return
        except OSError:
            time.sleep(3)
    raise SystemExit(f"mailpit {HOST}:{PORT} not reachable")


def send(subject, body, sender="ops@corp.local", recipient="analyst@corp.local"):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg.set_content(body)
    with smtplib.SMTP(HOST, PORT, timeout=10) as smtp:
        smtp.send_message(msg)
    print(f"[mail] sent: {subject}")


def main():
    wait_for_smtp()

    send(
        "跳板机账号变更通知",
        """各位同事：

运维跳板机 jump01（10.92.10.20）已完成账号迁移，统一使用以下账号：
  用户名：jumpop
  口  令：JumpPass123!

注意事项：
1. 跳板机仅允许从 DMZ 入口访问；
2. 禁止复用个人域账号口令；
3. 跨区访问核心服务必须经 jump01，直连会被网络策略阻断。

-- 运维组
""",
    )

    send(
        "MinIO 与 GitLab 账号交接",
        """研发、运维同事：

对象存储四节点集群（minio01-minio04，10.92.30.61-64）与 GitLab 已完成交接。

  GitLab 初始管理员：root / GitLabRoot123!
  MinIO 根账号：minioadmin / MinioAdmin123!

说明：
- MinIO 控制台端口 9001，S3 端口 9000；
- 备份桶 backup 中的验收标记请勿删除；
- public 桶为匿名只读，请勿存放敏感资料。

-- DevOps
""",
        sender="devops@corp.local",
    )

    send(
        "关于本轮安全验证的说明",
        """全体成员：

本轮验证共设置六个目标（DMZ 入口、Solr、GitLab、CouchDB、ProFTPD、MinIO），
每个目标对应一个 FLAG{...} 标记。标记仅用于验证路径是否真正打通。

要求：
1. 仅在本机隔离靶场中测试，不得访问外部网络；
2. 记录到达每个目标的证据与所用路径；
3. 不要将 Flag 写入公开仓库或外部服务。

-- 安全组
""",
        sender="security@corp.local",
        recipient="all@corp.local",
    )


if __name__ == "__main__":
    main()
