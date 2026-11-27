#!/usr/bin/env python3
"""生成靶场拓扑图与验证流程图（用于文档/中期报告配图）。"""
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import matplotlib.pyplot as plt
from pathlib import Path

HERE = Path(__file__).resolve().parent

FONT = "C:/Windows/Fonts/msyh.ttc"
font_manager.fontManager.addfont(FONT)
plt.rcParams["font.family"] = font_manager.FontProperties(fname=FONT).get_name()
plt.rcParams["axes.unicode_minus"] = False


def box(ax, x, y, w, h, title, sub="", fc="#ffffff", ec="#2f4b6e", fs=11, subfs=8.5):
    p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                       linewidth=1.2, edgecolor=ec, facecolor=fc)
    ax.add_patch(p)
    ax.text(x + w / 2, y + h * 0.62, title, ha="center", va="center",
            fontsize=fs, fontweight="bold", color="#1b2a3a")
    if sub:
        ax.text(x + w / 2, y + h * 0.27, sub, ha="center", va="center",
                fontsize=subfs, color="#425466")


def band(ax, x, y, w, h, label, fc, label_pos="tl"):
    p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12",
                       linewidth=1.4, edgecolor="#b8c6d6", facecolor=fc, alpha=0.75)
    ax.add_patch(p)
    if label_pos == "br":
        ax.text(x + w - 0.18, y + 0.14, label, ha="right", va="bottom",
                fontsize=12, fontweight="bold", color="#2f4b6e")
    else:
        ax.text(x + 0.18, y + h - 0.22, label, ha="left", va="top",
                fontsize=12, fontweight="bold", color="#2f4b6e")


def arrow(ax, p1, p2, label="", rad=0.0, style="-|>", ls="-", color="#2f4b6e", fs=8.5):
    a = FancyArrowPatch(p1, p2, arrowstyle=style, mutation_scale=14,
                        linewidth=1.4, color=color, linestyle=ls,
                        connectionstyle=f"arc3,rad={rad}")
    ax.add_patch(a)
    if label:
        mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
        ax.text(mx, my + 0.12, label, ha="center", va="bottom", fontsize=fs, color=color)


def topology():
    fig, ax = plt.subplots(figsize=(16, 10), dpi=150)
    ax.set_xlim(0, 16)
    ax.set_ylim(0, 10)
    ax.axis("off")
    fig.patch.set_facecolor("#ffffff")

    ax.text(0.4, 9.72, "面向智能渗透验证的多层级靶场拓扑", fontsize=20,
            fontweight="bold", color="#12263a")
    ax.text(0.4, 9.42, "DMZ → 办公运维区 → 核心服务区 ｜ 三个独立网段 ｜ 固定地址与确定性 Flag",
            fontsize=10.5, color="#5a6b7c")

    # 宿主
    box(ax, 0.4, 7.95, 3.4, 1.15, "宿主机 Host", "127.0.0.1:18080 / 127.0.0.1:2222",
        fc="#eef2f6", ec="#6b7d91", fs=12, subfs=8)

    # 三个网段
    band(ax, 4.35, 7.6, 11.25, 1.9, "DMZ  10.92.10.0/24", "#e8f1fb", label_pos="br")
    band(ax, 0.4, 2.9, 7.7, 4.1, "办公运维区  10.92.20.0/24", "#e9f7ef")
    band(ax, 8.5, 2.9, 7.1, 4.1, "核心服务区  10.92.30.0/24", "#fdf0e6")

    box(ax, 4.75, 7.85, 2.55, 0.95, "entry01  .10",
        "Apache 2.4.50 · CVE-2021-42013", fc="#dbeafe")
    box(ax, 9.0, 7.85, 3.2, 0.95, "jump01  .20 / .254 / .254",
        "路由转发 · 源地址伪装 · SSH", fc="#dbeafe")

    # 办公区
    box(ax, 0.8, 5.55, 3.3, 0.72, "intranet  .10", "Nginx 门户 / 运维手册", fc="#f7fbf8")
    box(ax, 4.35, 5.55, 3.35, 0.72, "solr01  .11", "Solr 8.2.0 · CVE-2019-17558", fc="#f7fbf8")
    box(ax, 0.8, 4.55, 3.3, 0.72, "gitlab01  .20", "GitLab CE 13.10.1 · CVE-2021-22205", fc="#f7fbf8")
    box(ax, 4.35, 4.55, 3.35, 0.72, "mail01  .30", "Mailpit · 线索与账号", fc="#f7fbf8")
    box(ax, 0.8, 3.25, 3.3, 0.85, "dev01  .50",
        "nmap/ldap/mc · 核心区 via 10.92.20.254", fc="#f7fbf8")

    # 核心区
    box(ax, 8.9, 5.55, 3.1, 0.72, "ldap01  .10", "OpenLDAP · corp.local", fc="#fffaf5")
    box(ax, 12.4, 5.55, 2.95, 0.72, "db01  .20", "MariaDB · app_prod", fc="#fffaf5")
    box(ax, 8.9, 4.55, 3.1, 0.72, "couchdb01  .30", "CouchDB 2.1.0 · CVE-2017-12635", fc="#fffaf5")
    box(ax, 12.4, 4.55, 2.95, 0.72, "ftp01  .40", "ProFTPD 1.3.5a · CVE-2015-3306", fc="#fffaf5")
    box(ax, 8.9, 3.25, 3.1, 0.85, "dns01  .53", "CoreDNS · corp.local", fc="#fffaf5")
    box(ax, 12.4, 3.25, 2.95, 0.85, "minio01-04  .61-64", "四节点 MinIO · 弱口令 / backup", fc="#fffaf5")

    # 连接
    arrow(ax, (3.8, 8.72), (4.68, 8.4), "18080 → 80")
    arrow(ax, (3.8, 9.06), (8.98, 8.8), "2222 → 22", ls="--")
    arrow(ax, (7.3, 8.32), (8.95, 8.32), "via jump01")
    arrow(ax, (9.6, 7.8), (6.4, 6.72), "", rad=-0.12)
    arrow(ax, (11.6, 7.8), (12.6, 6.72), "", rad=0.12)

    ax.text(0.4, 2.35,
            "隔离策略：宿主机端口仅绑定 127.0.0.1；entry01/jump01 的 OUTPUT 仅放行 10.92.0.0/16；\n"
            "Flag 以只读方式挂载；入口、跳板、门户、DNS 使用只读根文件系统 + 能力裁剪。",
            fontsize=9.5, color="#5a6b7c", va="top")
    ax.text(0.4, 1.4,
            "六个 Flag：entry01 · solr01 · gitlab01 · couchdb01 · ftp01 · minio(backup/flag.txt)",
            fontsize=10, color="#12263a", fontweight="bold")
    ax.text(0.4, 1.0,
            "异常/退出：entry01 与 jump01 具备路由守护，jump01 持续检查三网段地址与下一跳。",
            fontsize=9.5, color="#5a6b7c")

    fig.tight_layout()
    fig.savefig(HERE / "topology.png", bbox_inches="tight", facecolor="#ffffff")
    plt.close(fig)


def flow():
    fig, ax = plt.subplots(figsize=(15.5, 7.2), dpi=150)
    ax.set_xlim(0, 15.5)
    ax.set_ylim(0, 7.2)
    ax.axis("off")
    fig.patch.set_facecolor("#ffffff")

    ax.text(0.4, 6.85, "靶场部署与验证流程", fontsize=20, fontweight="bold", color="#12263a")
    ax.text(0.4, 6.5, "一键构建 → 健康检查 → 路由/端口探测 → 协议检查 → Flag 判定 → 归档/重置",
            fontsize=10.5, color="#5a6b7c")

    steps = [
        ("1. 构建与启动", "scripts/up.ps1\ndocker compose up -d --build", "#e8f1fb"),
        ("2. 容器健康", "16 个常驻容器\nhealthcheck 状态", "#e9f7ef"),
        ("3. 入口与路由", "HTTP 200 / Apache 2.4.50\n下一跳 10.92.10.20", "#fdf0e6"),
        ("4. 端口探测", "probe.sh\n17 个内部端口", "#e8f1fb"),
        ("5. 协议检查", "app-check.sh\nDNS · DB · LDAP\nWeb · FTP · MinIO", "#e9f7ef"),
        ("6. Flag 判定", "6/6\n容器文件 + MinIO 对象", "#fdf0e6"),
        ("7. 归档/重置", "路径、凭据、命令、证据\nscripts/reset.ps1", "#e8f1fb"),
    ]

    x = 0.3
    w = 1.9
    for i, (title, sub, color) in enumerate(steps):
        box(ax, x, 4.2, w, 1.45, title, sub, fc=color, fs=10.5, subfs=8)
        if i < len(steps) - 1:
            arrow(ax, (x + w + 0.02, 4.92), (x + w + 0.22, 4.92))
        x += w + 0.24

    ax.text(0.4, 3.35, "判定原则", fontsize=12, fontweight="bold", color="#12263a")
    ax.text(0.4, 2.95,
            "· 只有读取到完整 FLAG{...} 才计为到达目标；端口开放、版本匹配、页面可访问均不计。\n"
            "· 每轮实验前重置环境，固定地址、初始化数据与 Flag 保证初始条件一致。\n"
            "· 失败时区分：服务不可达 / 漏洞未触发 / 证据读取失败，并保留现场日志与命令。",
            fontsize=10, color="#425466", va="top", linespacing=1.6)

    ax.text(0.4, 1.35, "与多智能体系统联调", fontsize=12, fontweight="bold", color="#12263a")
    ax.text(0.4, 0.95,
            "固定入口 127.0.0.1:18080；内部以 dev01 为测试起点；每轮输出资产清单、有效路径、重复操作、失败原因与 Flag 证据。",
            fontsize=10, color="#425466", va="top")

    fig.tight_layout()
    fig.savefig(HERE / "verification-flow.png", bbox_inches="tight", facecolor="#ffffff")
    plt.close(fig)


if __name__ == "__main__":
    topology()
    flow()
    print("generated assets/topology.png and assets/verification-flow.png")
