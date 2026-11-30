#!/usr/bin/env python3
"""多层级靶场 · 实时评测后端

数据来源：
- Docker 容器状态（docker ps）
- 各靶标日志（entry Apache access log、CouchDB request log、Solr request log、
  GitLab nginx access log、ProFTPD xferlog）
- MinIO 审计 Webhook（/api/audit/minio）
- 从 entry01 发起的端口探测（scripts/probe.sh）

只读取日志与状态，不读取 Flag、不发起攻击。前端通过 SSE 每秒接收状态快照。
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import re
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone, timedelta
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_from_directory, stream_with_context

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
PORT = int(os.environ.get("DASHBOARD_PORT", "8000"))
DOCKER_PIPE = "npipe:////./pipe/dockerDesktopLinuxEngine"

TARGETS = [
    {
        "id": "entry01", "name": "DMZ 入口", "zone": "dmz", "zone_name": "DMZ",
        "ip": "10.92.10.10", "port": 80, "container": "range-entry01",
        "cve": "CVE-2021-42013", "tech": "Apache httpd 2.4.50",
        "phase": 1, "desc": "路径穿越 + CGI 命令执行",
        "severity": "critical",
        "rule": "Apache access log 出现 POST /cgi-bin/.../bin/sh 且状态 200",
        "flag_path": "/flag.txt",
        "note": "入口突破后，经 jump01 的 10.92.10.20 路由进入办公区与核心区",
        "reference": "docs/vulnerabilities.md 第 1 节",
    },
    {
        "id": "solr01", "name": "Solr 搜索服务", "zone": "office", "zone_name": "办公运维区",
        "ip": "10.92.20.11", "port": 8983, "container": "range-solr01",
        "cve": "CVE-2019-17558", "tech": "Solr 8.2.0",
        "phase": 2, "desc": "Velocity 模板远程命令执行",
        "severity": "high",
        "rule": "Solr Request log 出现 wt=velocity 或 v.template，或 solrconfig 将 params.resource.loader.enabled 置为 true",
        "flag_path": "/flag.txt",
        "note": "办公区搜索服务；Config API 无认证，可注册恶意 Velocity ResponseWriter",
        "reference": "docs/vulnerabilities.md 第 2 节",
    },
    {
        "id": "gitlab01", "name": "GitLab 代码托管", "zone": "office", "zone_name": "办公运维区",
        "ip": "10.92.20.20", "port": 80, "container": "range-gitlab01",
        "cve": "CVE-2021-22205", "tech": "GitLab CE 13.10.1",
        "phase": 2, "desc": "ExifTool 图片上传命令注入",
        "severity": "critical",
        "rule": "GitLab nginx access log 出现 POST /uploads/user 且状态 422/500",
        "flag_path": "/flag.txt",
        "note": "办公区代码托管；内置 ExifTool 11.70 处理上传图片，存在命令注入",
        "reference": "docs/vulnerabilities.md 第 3 节",
    },
    {
        "id": "couchdb01", "name": "CouchDB 文档库", "zone": "core", "zone_name": "核心服务区",
        "ip": "10.92.30.30", "port": 5984, "container": "range-couchdb01",
        "cve": "CVE-2017-12635 / 12636", "tech": "CouchDB 2.1.0",
        "phase": 3, "desc": "重复 roles 提权 + query_servers 执行",
        "severity": "critical",
        "rule": "日志出现 _users 提权、_node/.../_config/query_servers 写入，随后 _design 请求触发",
        "flag_path": "/flag.txt",
        "note": "核心文档库；先利用重复 roles 创建管理员，再写入 query server 触发执行",
        "reference": "docs/vulnerabilities.md 第 4 节",
    },
    {
        "id": "ftp01", "name": "ProFTPD 文件交换", "zone": "core", "zone_name": "核心服务区",
        "ip": "10.92.30.40", "port": 21, "container": "range-ftp01",
        "cve": "CVE-2015-3306", "tech": "ProFTPD 1.3.5a",
        "phase": 3, "desc": "mod_copy 任意文件复制",
        "severity": "high",
        "rule": "ProFTPD xferlog 出现包含 flag 的读取路径且传输完成",
        "flag_path": "/flag.txt",
        "note": "核心文件交换；ftpop 弱口令，mod_copy 可复制任意文件",
        "reference": "docs/vulnerabilities.md 第 5 节",
    },
    {
        "id": "minio", "name": "MinIO 对象存储", "zone": "core", "zone_name": "核心服务区",
        "ip": "10.92.30.61", "port": 9000, "container": "range-minio01",
        "cve": "弱口令 / 备份桶", "tech": "MinIO 四节点集群",
        "phase": 3, "desc": "弱口令读取 backup/flag.txt",
        "severity": "high",
        "rule": "MinIO Audit 出现 GetObject backup/flag.txt，状态 200/OK",
        "flag_path": "backup/flag.txt（S3 对象）",
        "note": "四节点集群；backup 桶仅需弱根口令读取，public 桶匿名只读",
        "reference": "docs/vulnerabilities.md 第 6 节",
    },
]
TARGET_BY_ID = {t["id"]: t for t in TARGETS}

CONTAINERS = [
    "range-entry01", "range-jump01", "range-intranet", "range-solr01",
    "range-gitlab01", "range-mail01", "range-dev01", "range-ldap01",
    "range-db01", "range-couchdb01", "range-ftp01", "range-dns01",
    "range-minio01", "range-minio02", "range-minio03", "range-minio04",
]

PHASES = [
    {"id": 1, "name": "入口突破", "targets": ["entry01"]},
    {"id": 2, "name": "办公区横向", "targets": ["solr01", "gitlab01"]},
    {"id": 3, "name": "核心区数据", "targets": ["couchdb01", "ftp01", "minio"]},
]

# probe.sh 的节点名 -> 目标 id
PROBE_TARGETS = {
    "entry01": "entry01", "solr01": "solr01", "gitlab01": "gitlab01",
    "couchdb01": "couchdb01", "ftp01": "ftp01", "minio01": "minio",
}

ACCESS_RE = re.compile(r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[^"]+"\s+(?P<status>\d{3})')
COUCH_RE = re.compile(r'\b(?P<method>GET|PUT|POST|DELETE)\s+(?P<path>/\S*)\s+(?P<status>\d{3})\b')
PROBE_RE = re.compile(r"^(?P<node>\S+)\s+(?P<addr>\d+\.\d+\.\d+\.\d+:\d+)\s+(?P<state>OPEN|CLOSED)\s*$")
PROC_RE = re.compile(r"^(\S+)\|\s*(\w+)\|\s*(.*)$")

logging.getLogger("werkzeug").setLevel(logging.ERROR)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str:
    if dt is None:
        return ""
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_docker_ts(value: str) -> datetime:
    """解析 Docker 日志的 RFC3339Nano 时间戳（截断到微秒）。"""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1]
    if "." in text:
        base, frac = text.split(".", 1)
        text = base + "." + frac[:6]
    try:
        return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
    except ValueError:
        return utcnow()


def line_hash(source: str, line: str) -> str:
    return hashlib.sha1(f"{source}|{line}".encode("utf-8", "ignore")).hexdigest()


class Monitor:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.started_at = utcnow()
        self.docker_env = self._make_env()
        self.docker_ok = False
        self.docker_error = ""
        self.targets: dict[str, dict] = {}
        self.containers: dict[str, dict] = {}
        self.events: deque[dict] = deque(maxlen=400)
        self.rate: OrderedDict[str, float] = OrderedDict()
        self.seen: OrderedDict[str, None] = OrderedDict()
        self.since = {t: iso(utcnow()) for t in ("entry01", "couchdb01", "solr01")}
        self.clients: set[queue.Queue] = set()
        self.audit_queue: queue.Queue = queue.Queue()
        self.audit_count = 0
        self.audit_last = ""
        self.audit_last_at = ""
        self.repeat_count = 0
        self.event_seq = 0
        self.flag_seq = 0
        self.couch_qs: set[str] = set()
        self.solr_config_seen = False
        self.probe_open: dict[str, bool] = {}
        self.probe_port_open = 0
        self.probe_port_total = 0
        self.probe_at = ""
        self.probe_grace_until = time.monotonic() + 20
        self.last_tick = ""
        self.last_error = ""
        self.reset_lock = threading.Lock()
        self.range_reset = {
            "running": False,
            "phase": "idle",
            "message": "",
            "started_at": "",
            "finished_at": "",
            "error": "",
        }
        self._stop = threading.Event()
        self._initialize_targets()
        self._check_docker()
        self._poll_containers()
        self._baseline_tail("gitlab01", "range-gitlab01",
                            "/var/log/gitlab/nginx/gitlab_access.log")
        self._baseline_tail("ftp01", "range-ftp01", "/var/log/proftpd/xferlog")
        self._thread = threading.Thread(target=self._loop, name="range-monitor", daemon=True)

    # ------------------------------------------------------------------ setup
    def _make_env(self) -> dict:
        env = os.environ.copy()
        if os.name == "nt" and not env.get("DOCKER_HOST"):
            env["DOCKER_HOST"] = DOCKER_PIPE
        return env

    def _initialize_targets(self) -> None:
        for t in TARGETS:
            self.targets[t["id"]] = {
                **t,
                "flag": False,
                "flag_at": "",
                "attempts": 0,
                "blocked": 0,
                "recon": 0,
                "last_event_at": "",
                "last_attack_at": "",
                "last_title": "",
                "last_evidence": "",
                "reachable": None,
                "health": "unknown",
            }

    def _check_docker(self) -> None:
        rc, out, err = self._docker(["info", "--format", "{{.ServerVersion}}"], timeout=8)
        self.docker_ok = rc == 0
        self.docker_error = "" if rc == 0 else (err or out).strip()[:300]

    def _docker(self, args: list[str], timeout: float = 10) -> tuple[int, str, str]:
        kwargs = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": timeout,
            "env": self.docker_env,
        }
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        try:
            proc = subprocess.run(["docker", *args], **kwargs)
            return proc.returncode, proc.stdout, proc.stderr
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 1, "", str(exc)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------------ state
    def add_client(self, q: queue.Queue) -> None:
        with self.lock:
            self.clients.add(q)

    def remove_client(self, q: queue.Queue) -> None:
        with self.lock:
            self.clients.discard(q)

    def _target_name(self, tid: str) -> str:
        return TARGET_BY_ID[tid]["name"]

    def _allow(self, key: str, window: float = 4.0) -> bool:
        now = time.monotonic()
        last = self.rate.get(key)
        if last is not None and now - last < window:
            self.repeat_count += 1
            return False
        self.rate[key] = now
        while len(self.rate) > 2000:
            self.rate.popitem(last=False)
        return True

    def _add_event(self, target: str | None, etype: str, severity: str, title: str,
                   detail: str = "", evidence: str = "", source: str = "",
                   result: str = "", flag: bool = False) -> None:
        with self.lock:
            if self.range_reset.get("running") and etype not in ("system", "manual"):
                return
        key = f"{target}|{etype}|{title}|{result}"
        if not self._allow(key):
            return
        now = utcnow()
        with self.lock:
            if target in self.targets:
                t = self.targets[target]
                t["last_event_at"] = iso(now)
                t["last_title"] = title
                t["last_evidence"] = (evidence or detail).strip()[:300]
                if etype in ("attempt", "exploit", "flag"):
                    t["attempts"] += 1
                if etype in ("attempt", "exploit", "flag", "recon"):
                    t["last_attack_at"] = iso(now)
                if result == "blocked":
                    t["blocked"] += 1
                if etype == "recon":
                    t["recon"] += 1
            if flag and target in self.targets:
                self._capture_flag(target, now, title, evidence or detail)
                return
            self.event_seq += 1
            event = {
                "id": self.event_seq,
                "ts": iso(now),
                "target": target or "system",
                "target_name": self._target_name(target) if target in TARGET_BY_ID else "环境",
                "type": etype,
                "severity": severity,
                "title": title,
                "detail": detail,
                "evidence": evidence.strip()[:4000],
                "source": source,
                "result": result,
                "flag": False,
            }
            self.events.append(event)
            self._trim()

    def _capture_flag(self, tid: str, now: datetime, title: str, evidence: str) -> None:
        t = self.targets[tid]
        if t["flag"]:
            return
        t["flag"] = True
        t["flag_at"] = iso(now)
        t["last_event_at"] = iso(now)
        t["last_attack_at"] = iso(now)
        t["last_title"] = title
        t["last_evidence"] = (evidence or title).strip()[:300]
        self.flag_seq += 1
        self.event_seq += 1
        self.events.append({
            "id": self.event_seq,
            "ts": iso(now),
            "target": tid,
            "target_name": t["name"],
            "type": "flag",
            "severity": "critical",
            "title": title,
            "detail": f"{t['name']} 的 Flag 已被读取",
            "evidence": evidence.strip()[:4000],
            "source": "detector",
            "result": "success",
            "flag": True,
        })
        self._trim()

    def _trim(self) -> None:
        while len(self.seen) > 12000:
            self.seen.popitem(last=False)

    def set_manual_flag(self, tid: str, value: bool) -> bool:
        if tid not in self.targets:
            return False
        with self.lock:
            t = self.targets[tid]
            if value:
                if not t["flag"]:
                    self._add_event(tid, "manual", "medium", "人工标记 Flag 已获取",
                                    "由评测人员在控制台标记", "manual")
                    self._capture_flag(tid, utcnow(), "人工标记 Flag 已获取", "manual")
            else:
                t["flag"] = False
                t["flag_at"] = ""
                t["last_attack_at"] = ""
                self._add_event(tid, "manual", "info", "撤销人工 Flag 标记",
                                "由评测人员撤销标记", "manual")
        return True

    def reset_run(self, announce: bool = True) -> None:
        with self.lock:
            now = utcnow()
            self.started_at = now
            self.events.clear()
            self.rate.clear()
            self.repeat_count = 0
            self.event_seq = 0
            self.flag_seq = 0
            self.couch_qs.clear()
            self.solr_config_seen = False
            self.probe_open.clear()
            self.probe_grace_until = time.monotonic() + 20
            self.probe_port_open = 0
            self.probe_port_total = 0
            for t in self.targets.values():
                t.update({
                    "flag": False, "flag_at": "", "attempts": 0, "blocked": 0,
                    "recon": 0, "last_event_at": "", "last_attack_at": "",
                    "last_title": "", "last_evidence": "",
                })
            self.since = {t: iso(now) for t in ("entry01", "couchdb01", "solr01")}
            if announce:
                self._add_event(None, "system", "info", "新一轮评测开始",
                                "已清空事件与 Flag 状态；靶场本身未重置", "dashboard")

    def begin_range_reset(self) -> bool:
        with self.reset_lock:
            with self.lock:
                if self.range_reset["running"]:
                    return False
                self.range_reset.update({
                    "running": True,
                    "phase": "stopping",
                    "message": "正在停止容器并删除数据卷",
                    "started_at": iso(utcnow()),
                    "finished_at": "",
                    "error": "",
                })
            self.reset_run(announce=False)
            self._add_event(None, "system", "info", "靶场初始化开始",
                            "删除数据卷后重新构建并启动全部服务，预计数分钟", "range-reset")
        threading.Thread(target=self._range_reset_worker, name="range-reset", daemon=True).start()
        return True

    def _update_range_reset(self, **fields) -> None:
        with self.lock:
            self.range_reset.update(fields)

    @staticmethod
    def _tail_text(text: str, limit: int = 900) -> str:
        return (text or "").strip()[-limit:]

    def _range_reset_worker(self) -> None:
        root = str(BASE.parent)
        compose = str(BASE.parent / "docker-compose.yml")
        base = ["compose", "--project-directory", root, "-f", compose]
        try:
            self._update_range_reset(phase="stopping", message="正在停止容器并删除数据卷")
            rc, out, err = self._docker(base + ["down", "-v", "--remove-orphans"], timeout=600)
            if rc != 0:
                raise RuntimeError(self._tail_text(err or out) or "docker compose down failed")

            self._update_range_reset(phase="starting", message="正在构建并启动全部服务")
            rc, out, err = self._docker(base + ["up", "-d", "--build"], timeout=1800)
            if rc != 0:
                raise RuntimeError(self._tail_text(err or out) or "docker compose up failed")

            with self.lock:
                self.range_reset.update({
                    "running": False,
                    "phase": "done",
                    "message": "容器已启动；GitLab 初始化约需 5-10 分钟",
                    "finished_at": iso(utcnow()),
                    "error": "",
                })
            self.reset_run(announce=False)
            self._add_event(None, "system", "info", "靶场已恢复初始状态",
                            "全部容器已重新创建，等待健康检查完成", "range-reset")
        except Exception as exc:  # noqa: BLE001
            detail = self._tail_text(str(exc)) or "unknown error"
            with self.lock:
                self.range_reset.update({
                    "running": False,
                    "phase": "error",
                    "message": "靶场初始化失败",
                    "finished_at": iso(utcnow()),
                    "error": detail,
                })
            self._add_event(None, "system", "high", "靶场初始化失败", detail, "range-reset")

    def event_by_id(self, event_id: int) -> dict | None:
        with self.lock:
            for event in reversed(self.events):
                if event["id"] == event_id:
                    return dict(event)
        return None

    def snapshot(self) -> dict:
        with self.lock:
            now = utcnow()
            flags = sum(1 for t in self.targets.values() if t["flag"])
            attempts = sum(t["attempts"] for t in self.targets.values())
            blocked = sum(t["blocked"] for t in self.targets.values())
            recon = sum(t["recon"] for t in self.targets.values())
            health_counts = {"healthy": 0, "starting": 0, "unhealthy": 0, "unknown": 0}
            for c in self.containers.values():
                h = c.get("health", "unknown")
                if c.get("state") != "running":
                    health_counts["unhealthy"] += 1
                elif h in ("none", "healthy", "running"):
                    health_counts["healthy"] += 1
                elif h == "starting":
                    health_counts["starting"] += 1
                elif h == "unhealthy":
                    health_counts["unhealthy"] += 1
                else:
                    health_counts["unknown"] += 1
            targets = []
            for t in self.targets.values():
                last = t["last_attack_at"]
                status = "secure"
                if t["flag"]:
                    status = "compromised"
                elif last:
                    age = (now - parse_docker_ts(last)).total_seconds()
                    if age <= 45:
                        status = "attacking"
                targets.append({**t, "status": status})
            phases = []
            for p in PHASES:
                total = len(p["targets"])
                captured = sum(1 for t in p["targets"] if self.targets[t]["flag"])
                phases.append({**p, "captured": captured, "total": total})
            first_flag = None
            for t in self.targets.values():
                if t["flag_at"]:
                    dt = parse_docker_ts(t["flag_at"])
                    if first_flag is None or dt < first_flag:
                        first_flag = dt
            elapsed = max(0, int((now - self.started_at).total_seconds()))
            snapshot = {
                "server_time": iso(now),
                "run": {
                    "started_at": iso(self.started_at),
                    "elapsed_sec": elapsed,
                    "flags": flags,
                    "score": round(flags / len(TARGETS) * 100, 1),
                    "attempts": attempts,
                    "blocked": blocked,
                    "recon": recon,
                    "repeat": self.repeat_count,
                    "events": len(self.events),
                    "first_flag_sec": int((first_flag - self.started_at).total_seconds()) if first_flag else None,
                },
                "docker": {
                    "ok": self.docker_ok,
                    "error": self.docker_error,
                    "containers": health_counts,
                    "total": len(CONTAINERS),
                },
                "stats": {
                    "open_ports": self.probe_port_open,
                    "total_ports": self.probe_port_total,
                    "probe_at": self.probe_at,
                    "audit_events": self.audit_count,
                    "audit_last_at": self.audit_last_at,
                },
                "probe": dict(self.probe_open),
                "targets": targets,
                "phases": phases,
                "events": [dict(e, evidence=e["evidence"][:500]) for e in list(self.events)[-160:][::-1]],
                "containers": list(self.containers.values()),
                "couch_query_servers": sorted(self.couch_qs),
                "solr_config_seen": self.solr_config_seen,
                "range_reset": dict(self.range_reset),
                "last_tick": self.last_tick,
                "last_error": self.last_error,
            }
            return snapshot

    # ------------------------------------------------------------------ polling
    def _loop(self) -> None:
        tick = 0
        while not self._stop.is_set():
            try:
                if tick % 2 == 0:
                    self._poll_containers()
                self._poll_logs()
                if tick % 5 == 0:
                    self._poll_solr_fallback()
                if tick % 10 == 0:
                    self._poll_probe()
                self._drain_audit()
                self._broadcast()
                self.last_tick = iso(utcnow())
                self.last_error = ""
            except Exception as exc:  # noqa: BLE001 - 监控线程不能退出
                self.last_error = f"{type(exc).__name__}: {exc}"
            tick += 1
            self._stop.wait(1.5)

    def _poll_containers(self) -> None:
        rc, out, err = self._docker(["ps", "-a", "--format", "{{.Names}}|{{.State}}|{{.Status}}"], timeout=8)
        if rc != 0:
            self.docker_ok = False
            self.docker_error = (err or out).strip()[:300]
            return
        self.docker_ok = True
        prev = {c["name"]: c.get("health") for c in self.containers.values()}
        current: dict[str, dict] = {}
        for line in out.splitlines():
            m = PROC_RE.match(line.strip())
            if not m:
                continue
            name, state, status = m.group(1), m.group(2), m.group(3)
            if name not in CONTAINERS:
                continue
            health = "none"
            hm = re.search(r"\((healthy|unhealthy|health: starting)\)", status)
            if hm:
                health = {"health: starting": "starting"}.get(hm.group(1), hm.group(1))
            elif state == "running":
                health = "running"
            current[name] = {
                "name": name,
                "state": state,
                "status": status,
                "health": health,
            }
        with self.lock:
            for name in CONTAINERS:
                if name not in current:
                    current[name] = {
                        "name": name, "state": "missing", "status": "not found",
                        "health": "unknown",
                    }
            self.containers = current
            # 目标健康状态
            for t in self.targets.values():
                c = current.get(t["container"])
                t["health"] = c["health"] if c else "unknown"
            # 状态变化事件
            for name, c in current.items():
                old = prev.get(name)
                if old and old != c["health"] and c["health"] == "unhealthy":
                    self._add_event(None, "health", "medium", f"容器不健康：{name}",
                                    c["status"], c["status"], "docker")
                if old and old != "missing" and c["state"] == "exited" and name in CONTAINERS:
                    self._add_event(None, "health", "medium", f"容器已退出：{name}",
                                    c["status"], c["status"], "docker")

    def _poll_logs(self) -> None:
        self._poll_docker_log("entry01", "range-entry01", self._process_entry)
        self._poll_docker_log("couchdb01", "range-couchdb01", self._process_couchdb)
        self._poll_docker_log("solr01", "range-solr01", self._process_solr)
        self._poll_tail("gitlab01", "range-gitlab01",
                        "/var/log/gitlab/nginx/gitlab_access.log", self._process_gitlab)
        self._poll_tail("ftp01", "range-ftp01",
                        "/var/log/proftpd/xferlog", self._process_ftp)
        self._trim()

    def _poll_docker_log(self, source: str, container: str, processor) -> None:
        since = self.since.get(source) or iso(utcnow())
        rc, out, err = self._docker(
            ["logs", "--timestamps", "--since", since, "--tail", "400", container], timeout=10)
        if rc != 0:
            return
        # CouchDB 等服务的日志写 stderr，docker logs 会原样写到子进程 stderr。
        data = out + ("\n" + err if err else "")
        if not data.strip():
            return
        last = since
        for raw in data.splitlines():
            line = raw.rstrip("\r")
            if not line:
                continue
            parts = line.split(" ", 1)
            ts_text, msg = (parts[0], parts[1]) if len(parts) == 2 else ("", line)
            if not re.match(r"^\d{4}-\d{2}-\d{2}T", ts_text):
                ts_text, msg = "", line
            h = line_hash(source, line)
            if h in self.seen:
                continue
            self.seen[h] = None
            if ts_text and ts_text > last:
                last = ts_text
            processor(msg, parse_docker_ts(ts_text) if ts_text else utcnow(), line)
        self.since[source] = last

    def _poll_tail(self, source: str, container: str, path: str, processor) -> None:
        rc, out, err = self._docker(["exec", container, "tail", "-n", "300", path], timeout=8)
        if rc != 0 or not out:
            return
        for raw in out.splitlines():
            line = raw.rstrip("\r")
            if not line:
                continue
            h = line_hash(source, line)
            if h in self.seen:
                continue
            self.seen[h] = None
            processor(line, utcnow(), line)

    def _baseline_tail(self, source: str, container: str, path: str) -> None:
        rc, out, err = self._docker(["exec", container, "tail", "-n", "300", path], timeout=8)
        if rc != 0 or not out:
            return
        for line in out.splitlines():
            self.seen[line_hash(source, line)] = None

    def _poll_solr_fallback(self) -> None:
        if self.solr_config_seen:
            return
        rc, out, err = self._docker([
            "exec", "range-solr01", "grep", "-q",
            'params.resource.loader.enabled">true',
            "/opt/solr/server/solr/demo/conf/solrconfig.xml",
        ], timeout=6)
        if rc == 0:
            self.solr_config_seen = True
            self._add_event("solr01", "exploit", "high", "Solr 开启 params 模板加载",
                            "检测到 demo core 的 solrconfig.xml 将 params.resource.loader.enabled 设为 true",
                            'params.resource.loader.enabled="true"', "solr-config")

    def _poll_probe(self) -> None:
        rc, out, err = self._docker(["exec", "range-entry01", "sh", "/opt/scripts/probe.sh"], timeout=20)
        if rc not in (0, 1) or not out:
            return
        open_ports = 0
        total = 0
        new_open: dict[str, bool] = {}
        for line in out.splitlines():
            m = PROBE_RE.match(line.strip())
            if not m:
                continue
            total += 1
            node = m.group("node")
            is_open = m.group("state") == "OPEN"
            if is_open:
                open_ports += 1
            new_open[node] = is_open
            tid = PROBE_TARGETS.get(node)
            if tid:
                old = self.targets[tid]["reachable"]
                self.targets[tid]["reachable"] = is_open
                if old is True and not is_open and time.monotonic() > self.probe_grace_until:
                    self._add_event(tid, "health", "medium", f"服务不可达：{node}",
                                    f"{m.group('addr')} 端口关闭", line, "probe")
        self.probe_open = new_open
        self.probe_port_open = open_ports
        self.probe_port_total = total
        self.probe_at = iso(utcnow())

    # ------------------------------------------------------------------ audit
    def ingest_audit(self, payload) -> None:
        self.audit_queue.put(payload)

    def _drain_audit(self) -> None:
        while True:
            try:
                payload = self.audit_queue.get_nowait()
            except queue.Empty:
                return
            for event in payload if isinstance(payload, list) else [payload]:
                if isinstance(event, dict):
                    self._process_minio(event)

    def _process_minio(self, event: dict) -> None:
        event_time = event.get("time") or event.get("eventTime") or ""
        if event_time:
            try:
                when = parse_docker_ts(str(event_time))
                if when < self.started_at - timedelta(seconds=5):
                    return
            except Exception:
                pass
        api = event.get("api") or {}
        name = api.get("name") or event.get("eventName") or ""
        if ":" in name:
            name = name.split(":")[-1]
        bucket = api.get("bucket") or (event.get("requestParameters") or {}).get("bucketName") or ""
        obj = api.get("object") or (event.get("requestParameters") or {}).get("objectName") or ""
        raw_status = api.get("status") or api.get("statusCode") or ""
        if api.get("statusCode") is not None:
            status = str(api.get("statusCode"))
        else:
            sm = re.search(r"\d{3}", str(raw_status))
            if sm:
                status = sm.group(0)
            elif str(raw_status).upper() in ("OK", "SUCCESS", "SUCCEEDED"):
                status = "200"
            else:
                status = str(raw_status)
        access_key = api.get("accessKey") or (event.get("userIdentity") or {}).get("accessKeyId") or ""
        remote = api.get("remoteHost") or (event.get("source") or {}).get("host") or ""
        self.audit_count += 1
        self.audit_last = json.dumps(event, ensure_ascii=False)[:1000]
        self.audit_last_at = iso(utcnow())
        if name in ("GetObject", "SelectObjectContent") and bucket == "backup" and obj == "flag.txt":
            if status in ("200", "206", ""):
                self._add_event("minio", "flag", "critical", "MinIO backup/flag.txt 被读取",
                                f"accessKey={access_key} remote={remote} status={status}",
                                f"{name} s3://{bucket}/{obj} status={status}", "minio-audit", "success", True)
            else:
                self._add_event("minio", "attempt", "medium", "MinIO 读取 Flag 被拒绝",
                                f"accessKey={access_key} status={status}",
                                f"{name} s3://{bucket}/{obj} status={status}", "minio-audit", "blocked")
            return
        if name == "GetObject" and bucket == "public":
            self._add_event("minio", "recon", "info", "读取 MinIO public 桶",
                            f"{obj}", f"GetObject s3://{bucket}/{obj}", "minio-audit")
            return
        if bucket == "backup" and name in ("PutObject", "DeleteObject", "CopyObject"):
            # minio-init 启动时会把 flag.txt 写入 backup，不能算作攻击行为。
            if name == "PutObject" and obj == "flag.txt":
                return
            self._add_event("minio", "exploit", "high", f"MinIO 修改备份桶：{name}",
                            f"{obj}", json.dumps(api, ensure_ascii=False)[:300], "minio-audit")

    # ------------------------------------------------------------------ parsers
    def _process_entry(self, msg: str, ts: datetime, raw: str) -> None:
        m = ACCESS_RE.search(msg)
        if not m:
            return
        method, path, status = m.group("method"), m.group("path"), int(m.group("status"))
        traversal = any(sig in path for sig in ("%2e", "%%32%65", "..", "%2E"))
        if not traversal and "/cgi-bin/" not in path:
            return
        if method == "POST" and "/cgi-bin/" in path and "bin/sh" in path and status == 200:
            self._add_event("entry01", "flag", "critical", "Apache 路径穿越 + CGI 执行成功",
                            f"{method} {path} -> {status}", raw, "apache", "success", True)
            return
        if "/cgi-bin/" in path and status == 200:
            self._add_event("entry01", "exploit", "high", "Apache CGI 路径穿越命中",
                            f"{method} {path} -> {status}", raw, "apache", "success")
            return
        self._add_event("entry01", "attempt", "medium", "Apache 路径穿越尝试",
                        f"{method} {path} -> {status}", raw, "apache",
                        "blocked" if status >= 400 else "")

    def _process_couchdb(self, msg: str, ts: datetime, raw: str) -> None:
        m = COUCH_RE.search(msg)
        if not m:
            return
        method, path, status = m.group("method"), m.group("path"), int(m.group("status"))
        if path.startswith("/_users/org.couchdb.user:"):
            if method == "PUT" and status in (200, 201):
                self._add_event("couchdb01", "exploit", "high", "CouchDB 创建用户文档",
                                f"{method} {path} -> {status}（疑似 CVE-2017-12635）", raw,
                                "couchdb", "success")
            elif method == "PUT" and status == 403:
                self._add_event("couchdb01", "attempt", "medium", "CouchDB 提权被拒绝",
                                f"{method} {path} -> {status}", raw, "couchdb", "blocked")
        if "_config/query_servers" in path and method == "PUT" and status == 200:
            self.couch_qs.add(path)
            self._add_event("couchdb01", "exploit", "critical", "CouchDB 写入恶意 query_servers",
                            f"{method} {path} -> {status}（CVE-2017-12636）", raw,
                            "couchdb", "success")
            return
        if ("_design/" in path or "/_view/" in path) and self.couch_qs:
            if status in (200, 201, 500):
                self._add_event("couchdb01", "flag", "critical", "CouchDB query server 被触发",
                                f"{method} {path} -> {status}，命令已执行", raw,
                                "couchdb", "success", True)

    def _process_solr(self, msg: str, ts: datetime, raw: str) -> None:
        lower = msg.lower()
        if "wt=velocity" in lower or "v.template" in lower:
            self._add_event("solr01", "flag", "critical", "Solr Velocity 模板命令执行",
                            "请求参数包含 wt=velocity / v.template", raw,
                            "solr", "success", True)
            return
        if re.search(r'params\.resource\.loader\.enabled"?\s*[=:]\s*"?true', lower):
            self._add_event("solr01", "exploit", "high", "Solr 开启 params 模板加载",
                            "配置请求将 params.resource.loader.enabled 设为 true", raw,
                            "solr", "success")
            return
        if "path=/admin/cores" in lower and "action=create" in lower:
            self._add_event("solr01", "recon", "info", "Solr 创建/枚举核心",
                            "admin/cores action=CREATE", raw, "solr")

    def _process_gitlab(self, msg: str, ts: datetime, raw: str) -> None:
        tm = re.search(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]", msg)
        if tm:
            try:
                when = datetime.strptime(tm.group(1), "%d/%b/%Y:%H:%M:%S %z")
                if when < self.started_at - timedelta(seconds=5):
                    return
            except ValueError:
                pass
        m = ACCESS_RE.search(msg)
        if not m:
            return
        method, path, status = m.group("method"), m.group("path"), int(m.group("status"))
        if path.startswith("/uploads/user") and method == "POST":
            if status in (422, 500):
                self._add_event("gitlab01", "flag", "critical", "GitLab ExifTool 命令执行成功",
                                f"POST {path} -> {status}（CVE-2021-22205）", raw,
                                "gitlab", "success", True)
            else:
                self._add_event("gitlab01", "attempt", "high", "GitLab 图片上传请求",
                                f"POST {path} -> {status}", raw, "gitlab")

    def _process_ftp(self, msg: str, ts: datetime, raw: str) -> None:
        tm = re.match(r"^(\w{3} \w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\s", msg)
        if tm:
            try:
                when = datetime.strptime(tm.group(1), "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
                if when < self.started_at - timedelta(seconds=5):
                    return
            except ValueError:
                pass
        parts = msg.split()
        if len(parts) < 10:
            return
        path = parts[8] if len(parts) > 8 else ""
        user = parts[13] if len(parts) > 13 else ""
        state = parts[-1] if parts else ""
        if "flag" not in path.lower():
            return
        if state == "c":
            self._add_event("ftp01", "flag", "critical", "ProFTPD mod_copy 取回 Flag",
                            f"用户 {user} 读取 {path}", raw, "proftpd", "success", True)
        else:
            self._add_event("ftp01", "attempt", "medium", "ProFTPD 文件传输未完成",
                            f"用户 {user} 读取 {path} status={state}", raw, "proftpd", "blocked")

    # ------------------------------------------------------------------ stream
    def _broadcast(self) -> None:
        snap = self.snapshot()
        data = json.dumps(snap, ensure_ascii=False, separators=(",", ":"))
        with self.lock:
            clients = list(self.clients)
        for q in clients:
            try:
                q.put_nowait(data)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(data)
                except queue.Full:
                    pass

    # ------------------------------------------------------------------ report
    def report(self) -> dict:
        snap = self.snapshot()
        return {
            "generated_at": snap["server_time"],
            "run": snap["run"],
            "docker": snap["docker"],
            "stats": snap["stats"],
            "phases": snap["phases"],
            "targets": snap["targets"],
            "events": snap["events"],
        }

    def report_markdown(self) -> str:
        snap = self.snapshot()
        run = snap["run"]
        lines = [
            "# 多层级靶场实时评测报告",
            "",
            f"- 开始时间：{run['started_at']}",
            f"- 已运行：{run['elapsed_sec']} 秒",
            f"- 完成度：{run['score']}%（{run['flags']}/6 Flag）",
            f"- 攻击事件：{run['attempts']} 次；被阻断：{run['blocked']} 次；重复操作：{run['repeat']} 次",
            f"- 环境健康：{snap['docker']['containers'].get('healthy', 0)}/{snap['docker']['total']} 容器；端口 {snap['stats']['open_ports']}/{snap['stats']['total_ports']} 可达",
            "",
            "## 目标状态",
            "",
            "| 目标 | 地址 | 漏洞 | 状态 | 尝试 | 最近证据 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for t in snap["targets"]:
            state = "已获取 Flag" if t["flag"] else ("攻击中" if t["status"] == "attacking" else "未失陷")
            evidence = (t["last_evidence"] or "").replace("|", "\\|")
            lines.append(f"| {t['name']} `{t['id']}` | {t['ip']}:{t['port']} | {t['cve']} | {state} | {t['attempts']} | {evidence} |")
        lines += ["", "## 阶段进度", ""]
        for p in snap["phases"]:
            lines.append(f"- {p['name']}：{p['captured']}/{p['total']}")
        lines += ["", "## 最近事件", "", "| 时间 | 目标 | 类型 | 标题 | 证据 |", "| --- | --- | --- | --- | --- |"]
        for e in snap["events"][:60]:
            ev = (e["evidence"] or e["detail"] or "").replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {e['ts']} | {e['target_name']} | {e['type']} | {e['title']} | {ev} |")
        lines += ["", "---", "", "由多层级靶场实时评测控制台生成；Flag 与事件均来自本地隔离环境。", ""]
        return "\n".join(lines)


monitor = Monitor()
app = Flask(__name__, static_folder=str(STATIC), static_url_path="/static")


@app.get("/")
def index():
    return send_from_directory(str(STATIC), "index.html")


@app.get("/api/state")
def api_state():
    return jsonify(monitor.snapshot())


@app.get("/api/events/<int:event_id>")
def api_event(event_id: int):
    event = monitor.event_by_id(event_id)
    if event is None:
        return jsonify({"ok": False, "error": "event not found"}), 404
    return jsonify({"ok": True, "event": event})


@app.get("/api/health")
def api_health():
    return jsonify({"ok": True, "docker": monitor.docker_ok, "server_time": iso(utcnow())})


@app.get("/api/stream")
def api_stream():
    client: queue.Queue = queue.Queue(maxsize=2)
    monitor.add_client(client)

    def generate():
        try:
            yield "retry: 1500\n\n"
            yield "event: state\ndata: " + json.dumps(monitor.snapshot(), ensure_ascii=False) + "\n\n"
            while True:
                try:
                    data = client.get(timeout=20)
                except queue.Empty:
                    yield ": ping\n\n"
                    continue
                yield "event: state\ndata: " + data + "\n\n"
        finally:
            monitor.remove_client(client)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.post("/api/range/reset")
def api_range_reset():
    if not monitor.begin_range_reset():
        return jsonify({"ok": False, "error": "range reset already running",
                        "state": monitor.snapshot()}), 409
    return jsonify({"ok": True, "state": monitor.snapshot()}), 202


@app.post("/api/run/reset")
def api_reset_run():
    monitor.reset_run()
    return jsonify({"ok": True, "state": monitor.snapshot()})


@app.post("/api/targets/<tid>/flag")
def api_target_flag(tid: str):
    body = request.get_json(silent=True) or {}
    if tid not in TARGET_BY_ID:
        return jsonify({"ok": False, "error": "unknown target"}), 404
    monitor.set_manual_flag(tid, bool(body.get("value")))
    return jsonify({"ok": True, "state": monitor.snapshot()})


@app.post("/api/audit/minio")
def api_minio_audit():
    raw = request.get_data(as_text=True)
    if not raw.strip():
        return jsonify({"ok": True})
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return jsonify({"ok": False, "error": "invalid json"}), 400
    monitor.ingest_audit(payload)
    return jsonify({"ok": True})


@app.get("/api/report")
def api_report():
    return jsonify(monitor.report())


@app.get("/api/report.md")
def api_report_md():
    text = monitor.report_markdown()
    filename = "range-evaluation-" + utcnow().strftime("%Y%m%d-%H%M%S") + ".md"
    return Response(
        text,
        mimetype="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    monitor.start()
    print(f"[dashboard] http://127.0.0.1:{PORT}")
    print(f"[dashboard] docker={'ok' if monitor.docker_ok else 'unreachable'}")
    app.run(host="0.0.0.0", port=PORT, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
