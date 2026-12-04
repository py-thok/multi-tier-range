(() => {
  "use strict";

  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

  const state = {
    data: null,
    filter: "all",
    connected: false,
    lastEventId: 0,
    lastTimelineCount: 0,
    lastResetPhase: null,
    selectedTarget: null,
    selectedEvent: null,
    eventDetail: null,
    prevFlags: null,
    lastStateAt: 0,
    es: null,
    timer: null,
  };

  // 拓扑节点坐标（viewBox 0 0 1000 520）
  const NODES = {
    host:      { x: 28,  y: 30,  w: 172, h: 70, name: "宿主机 Host", sub: "127.0.0.1:18080 / :2222", ip: "", kind: "host" },
    entry01:   { x: 268, y: 40,  w: 164, h: 72, name: "entry01", sub: "Apache 2.4.50", ip: "10.92.10.10", target: "entry01" },
    jump01:    { x: 648, y: 40,  w: 184, h: 72, name: "jump01", sub: "三网段路由 / SSH", ip: ".20 / .20.254 / .30.254", aux: "jump01" },
    intranet:  { x: 54,  y: 218, w: 158, h: 62, name: "intranet", sub: "内网门户", ip: "10.92.20.10", aux: "intranet" },
    solr01:    { x: 262, y: 218, w: 190, h: 62, name: "solr01", sub: "Solr 8.2.0", ip: "10.92.20.11", target: "solr01" },
    gitlab01:  { x: 54,  y: 313, w: 158, h: 62, name: "gitlab01", sub: "GitLab CE 13.10.1", ip: "10.92.20.20", target: "gitlab01" },
    mail01:    { x: 262, y: 313, w: 190, h: 62, name: "mail01", sub: "Mailpit", ip: "10.92.20.30", aux: "mail01" },
    dev01:     { x: 54,  y: 418, w: 158, h: 70, name: "dev01", sub: "工作站 · 跨区 via .254", ip: "10.92.20.50", aux: "dev01" },
    ldap01:    { x: 542, y: 218, w: 170, h: 62, name: "ldap01", sub: "OpenLDAP", ip: "10.92.30.10", aux: "ldap01" },
    db01:      { x: 758, y: 218, w: 194, h: 62, name: "db01", sub: "MariaDB", ip: "10.92.30.20", aux: "db01" },
    couchdb01: { x: 542, y: 313, w: 170, h: 62, name: "couchdb01", sub: "CouchDB 2.1.0", ip: "10.92.30.30", target: "couchdb01" },
    ftp01:     { x: 758, y: 313, w: 194, h: 62, name: "ftp01", sub: "ProFTPD 1.3.5a", ip: "10.92.30.40", target: "ftp01" },
    dns01:     { x: 542, y: 418, w: 170, h: 62, name: "dns01", sub: "CoreDNS", ip: "10.92.30.53", aux: "dns01" },
    minio:     { x: 758, y: 418, w: 194, h: 70, name: "minio01-04", sub: "四节点对象存储", ip: "10.92.30.61-64", target: "minio" },
  };

  const LINKS = [
    { d: "M200,66 C232,66 242,76 264,78", watch: ["entry01"] },
    { d: "M200,52 C320,14 540,14 644,52", watch: [] },
    { d: "M432,78 L644,78", watch: ["entry01"] },
    { d: "M700,112 C610,150 430,160 330,188", watch: ["solr01", "gitlab01", "entry01"] },
    { d: "M790,112 C820,150 780,165 730,188", watch: ["couchdb01", "ftp01", "minio"] },
  ];

  const AUX_CONTAINER = {
    jump01: "range-jump01", intranet: "range-intranet", mail01: "range-mail01",
    dev01: "range-dev01", ldap01: "range-ldap01", db01: "range-db01", dns01: "range-dns01",
  };

  const TYPE_LABEL = {
    flag: "FLAG", exploit: "EXPLOIT", attempt: "ATTEMPT", recon: "RECON",
    health: "HEALTH", system: "SYSTEM", manual: "MANUAL",
  };

  const STATUS_TEXT = { secure: "安全", attacking: "攻击中", compromised: "已失陷", offline: "不可达", unknown: "未知" };

  // ------------------------------------------------------------ utilities
  function fmtClock(iso) {
    if (!iso) return "--:--:--";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "--:--:--";
    return d.toLocaleTimeString("zh-CN", { hour12: false });
  }

  function fmtDuration(sec) {
    if (sec === null || sec === undefined) return "--";
    const s = Math.max(0, Math.floor(sec));
    const h = String(Math.floor(s / 3600)).padStart(2, "0");
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
    const r = String(s % 60).padStart(2, "0");
    return `${h}:${m}:${r}`;
  }

  function shortDuration(sec) {
    if (sec === null || sec === undefined) return "--";
    if (sec < 60) return `${sec}s`;
    return `${Math.floor(sec / 60)}m ${sec % 60}s`;
  }

  function containerOf(name) {
    return (state.data?.containers || []).find((c) => c.name === name);
  }

  function targetOf(id) {
    return (state.data?.targets || []).find((t) => t.id === id);
  }

  function auxStatus(id) {
    const probe = state.data?.probe;
    if (probe && Object.prototype.hasOwnProperty.call(probe, id)) {
      return probe[id] ? "secure" : "offline";
    }
    const c = containerOf(AUX_CONTAINER[id]);
    if (c) {
      if (c.state !== "running") return "offline";
      if (c.health === "unhealthy") return "offline";
      return "secure";
    }
    return "unknown";
  }

  function statusOf(node) {
    if (node.target) return targetOf(node.target)?.status || "unknown";
    if (node.aux) return auxStatus(node.aux);
    return "secure";
  }

  function isHot(node) {
    const s = statusOf(node);
    return s === "compromised" || s === "attacking";
  }

  // ------------------------------------------------------------ topology
  function buildTopology() {
    const zone = (x, y, w, h, cls, title, sub = "") => `
      <g>
        <rect class="zone ${cls}" x="${x}" y="${y}" width="${w}" height="${h}" rx="12"></rect>
        ${title ? `<text class="zone-label" x="${x + 14}" y="${y + 20}">${esc(title)}</text>` : ""}
        ${sub ? `<text class="zone-sub" x="${x + 14}" y="${y + 33}">${esc(sub)}</text>` : ""}
      </g>`;

    const links = LINKS.map((l, i) => `
      <path class="link ${l.dashed ? 'dashed' : ''}" data-link="${i}"
            d="${l.d}" ${l.dashed ? 'stroke-dasharray="2 6"' : ''}></path>`).join("");

    const nodes = Object.entries(NODES).map(([id, n]) => `
      <g class="node status-unknown" data-node="${id}" ${n.target ? `data-target="${n.target}"` : ""}>
        <rect x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}" rx="9"></rect>
        <circle class="node-led" cx="${n.x + n.w - 11}" cy="${n.y + 11}" r="3"></circle>
        <text class="node-name" x="${n.x + 11}" y="${n.y + 22}">${esc(n.name)}</text>
        <text class="node-sub" x="${n.x + 11}" y="${n.y + 36}">${esc(n.sub)}</text>
        <text class="node-ip" x="${n.x + 11}" y="${n.y + 49}">${esc(n.ip)}</text>
      </g>`).join("");

    const svg = `
      <svg class="topo-svg" viewBox="0 0 1000 540" role="img" aria-label="靶场攻击拓扑">
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5"
                  markerWidth="6" markerHeight="6" orient="auto">
            <path d="M0,0 L10,5 L0,10 z" fill="#2f5470"></path>
          </marker>
          <marker id="arrow-active" viewBox="0 0 10 10" refX="9" refY="5"
                  markerWidth="6" markerHeight="6" orient="auto">
            <path d="M0,0 L10,5 L0,10 z" fill="#3ee0ff"></path>
          </marker>
          <marker id="arrow-hot" viewBox="0 0 10 10" refX="9" refY="5"
                  markerWidth="6" markerHeight="6" orient="auto">
            <path d="M0,0 L10,5 L0,10 z" fill="#ff5d6c"></path>
          </marker>
        </defs>
        ${zone(232, 14, 748, 138, "", "", "")}
        <text class="zone-label" x="966" y="32" text-anchor="end">DMZ · 10.92.10.0/24</text>
        ${zone(30, 184, 460, 330, "zone-office", "办公运维区 · 10.92.20.0/24")}
        ${zone(518, 184, 462, 330, "zone-core", "核心服务区 · 10.92.30.0/24")}
        <text class="host-note" x="36" y="150">18080 → 80 / 2222 → 22</text>
        ${links}
        <text class="link-label" x="224" y="58">18080</text>
        <text class="link-label" x="430" y="24">2222</text>
        <text class="link-label" x="505" y="70">跨区路由</text>
        <text class="link-label" x="500" y="174">转发 / NAT</text>
        <text class="link-label" x="760" y="174">转发 / NAT</text>
        ${nodes}
        <text class="topo-footnote" x="40" y="534">dev01 跨区路由：10.92.10.0/24、10.92.30.0/24 → 10.92.20.254 (jump01)</text>
      </svg>`;
    $("#topology").innerHTML = svg;
    $$("#topology .node[data-target]").forEach((el) => {
      el.addEventListener("click", () => openTarget(el.dataset.target));
    });
  }

  function updateTopology() {
    if (!state.data) return;
    $$("#topology .node").forEach((el) => {
      const id = el.dataset.node;
      const node = NODES[id];
      if (!node) return;
      const st = statusOf(node);
      el.setAttribute("class", `node status-${st}`);
    });
    LINKS.forEach((l, i) => {
      const path = $(`#topology [data-link="${i}"]`);
      if (!path) return;
      const watched = l.watch.map((id) => NODES[id]).filter(Boolean);
      const active = watched.length > 0 && watched.some(isHot);
      const hot = watched.some((n) => statusOf(n) === "compromised");
      path.setAttribute("class", `link ${active ? "active" : ""} ${hot ? "hot" : ""} ${l.dashed ? "dashed" : ""}`);
      path.setAttribute("marker-end", `url(#${hot ? "arrow-hot" : active ? "arrow-active" : "arrow"})`);
    });
  }

  // ------------------------------------------------------------ stats
  function renderStats() {
    const run = state.data.run;
    const p = Math.min(100, Math.round(run.score));
    $("#scoreRing").style.setProperty("--p", p);
    $("#scoreValue").textContent = p;
    $("#scoreText").textContent = `${run.flags} / 6 Flag`;
    $("#scoreSub").textContent = run.flags === 0 ? "等待攻击开始" : (run.flags === 6 ? "全部目标已失陷" : "攻击进行中");
    $("#flagCount").textContent = `${run.flags} / 6`;
    $("#flagDots").innerHTML = Array.from({ length: 6 }, (_, i) => `<i class="${i < run.flags ? "on" : ""}"></i>`).join("");
    $("#attemptCount").textContent = run.attempts;
    $("#attemptSub").textContent = `阻断 ${run.blocked} · 重复 ${run.repeat}`;
    const hc = state.data.docker?.containers || {};
    $("#healthCount").textContent = `${hc.healthy || 0} / ${state.data.docker?.total || 16}`;
    $("#healthSub").textContent = `端口 ${state.data.stats.open_ports} / ${state.data.stats.total_ports} 可达`;
    $("#targetSummary").textContent = `${state.data.targets.length} 个目标 · ${run.flags} 个已失陷`;
    $("#runChip").textContent = state.data.docker?.ok ? "LIVE RUN" : "DOCKER OFFLINE";
    $("#runChip").style.color = state.data.docker?.ok ? "" : "var(--red)";
  }

  function renderPhases() {
    $("#phases").innerHTML = state.data.phases.map((p) => {
      const pct = p.total ? Math.round((p.captured / p.total) * 100) : 0;
      return `
        <div class="phase ${p.captured === p.total ? "done" : ""}">
          <div class="phase-top">
            <span class="phase-name"><span class="phase-index">${p.id}</span>${esc(p.name)}</span>
            <span class="phase-count">${p.captured}/${p.total}</span>
          </div>
          <div class="phase-bar"><i style="width:${pct}%"></i></div>
        </div>`;
    }).join("");
    $("#firstFlag").textContent = state.data.run.first_flag_sec === null ? "--" : shortDuration(state.data.run.first_flag_sec);
    $("#blockedCount").textContent = state.data.run.blocked;
    $("#repeatCount").textContent = state.data.run.repeat;
    $("#auditCount").textContent = state.data.stats.audit_events;
    $("#auditText").textContent = state.data.stats.audit_last_at
      ? `MinIO 审计正常 · ${fmtClock(state.data.stats.audit_last_at)}`
      : "MinIO 审计等待中";
  }

  // ------------------------------------------------------------ range reset
  function renderReset() {
    const r = state.data?.range_reset || {};
    const btn = $("#initRangeBtn");
    const banner = $("#resetBanner");
    const phase = r.phase || "idle";
    if (!btn || !banner) return;
    const hc = state.data?.docker?.containers || {};
    const starting = (hc.starting || 0) + (hc.unhealthy || 0) + (hc.unknown || 0);
    const waiting = phase === "done" && starting > 0;
    btn.disabled = Boolean(r.running) || waiting || Boolean(state.data && !state.data.docker.ok);
    btn.textContent = r.running ? "初始化中…" : "初始化靶场";
    const showBanner = Boolean(r.running) || phase === "error" || waiting;
    banner.classList.toggle("hidden", !showBanner);
    banner.classList.toggle("error", phase === "error");
    if (phase === "error") {
      $("#resetTitle").textContent = "靶场初始化失败";
      $("#resetMessage").textContent = r.error || "请查看后端日志";
      $("#resetPhase").textContent = "ERROR";
    } else if (waiting) {
      $("#resetTitle").textContent = "服务启动中";
      $("#resetMessage").textContent = `仍有 ${starting} 个容器初始化中；GitLab 约需 5-10 分钟`;
      $("#resetPhase").textContent = "WAITING";
    } else {
      $("#resetTitle").textContent = "正在初始化靶场";
      $("#resetMessage").textContent = r.error || r.message || "删除数据卷并重新构建服务";
      $("#resetPhase").textContent = phase.toUpperCase();
    }
    if (state.lastResetPhase && state.lastResetPhase !== phase) {
      if (phase === "done") toast("靶场初始化完成", "容器已启动，GitLab 初始化约需 5-10 分钟");
      if (phase === "error") toast("靶场初始化失败", r.error || "请查看后端日志", true);
    }
    state.lastResetPhase = phase;
  }

  // ------------------------------------------------------------ target drawer
  function phaseName(id) {
    return (state.data?.phases || []).find((p) => p.id === id)?.name || `阶段 ${id}`;
  }

  function openTarget(id) {
    if (!targetOf(id)) return;
    state.selectedTarget = id;
    $("#targetDrawer").classList.remove("hidden");
    $("#drawerBackdrop").classList.remove("hidden");
    $("#targetDrawer").setAttribute("aria-hidden", "false");
    document.body.classList.add("drawer-open");
    renderDrawer();
  }

  function closeDrawer() {
    state.selectedTarget = null;
    $("#targetDrawer").classList.add("hidden");
    $("#drawerBackdrop").classList.add("hidden");
    $("#targetDrawer").setAttribute("aria-hidden", "true");
    document.body.classList.remove("drawer-open");
  }

  function renderDrawer() {
    const t = targetOf(state.selectedTarget);
    if (!t) return;
    const hc = containerOf(t.container);
    const status = t.flag ? "compromised" : (t.reachable === false ? "offline" : t.status);
    const statusText = t.flag ? "已失陷" : (t.reachable === false ? "不可达" : (STATUS_TEXT[t.status] || "安全"));
    const reach = t.reachable === true ? "可达" : (t.reachable === false ? "不可达" : "未知");
    const health = hc ? `${hc.health}` : "未知";
    const cstate = hc ? hc.status : "未知";
    const events = (state.data.events || []).filter((e) => e.target === t.id).slice(0, 30);
    const evidence = t.last_evidence || "暂无攻击证据";
    const eventHtml = events.length ? events.map((e) => `
      <div class="drawer-event ${e.type === "flag" ? "flag" : ""}" data-event-id="${e.id}">
        <div class="de-top"><span>${fmtClock(e.ts)}</span><span>${TYPE_LABEL[e.type] || e.type}</span></div>
        <div class="de-title">${esc(e.title)}</div>
        <div class="de-evidence" title="${esc(e.evidence || e.detail || "")}">${esc(e.evidence || e.detail || "")}</div>
      </div>`).join("") : `<div class="drawer-empty">该目标暂无事件</div>`;

    $("#drawerZone").textContent = t.zone_name;
    $("#drawerTitle").textContent = t.name;
    $("#drawerAddr").textContent = `${t.id} · ${t.ip}:${t.port}`;
    $("#drawerBody").innerHTML = `
      <div class="drawer-status">
        <span class="status-pill ${status}">${statusText}</span>
        <span>尝试 <strong>${t.attempts}</strong> · 阻断 <strong>${t.blocked}</strong> · 侦察 <strong>${t.recon}</strong></span>
        <span>Flag <strong>${t.flag ? "已获取" : "未获取"}</strong></span>
      </div>

      <section class="drawer-section">
        <h3>基础信息</h3>
        <dl class="kv">
          <dt>区域</dt><dd>${esc(t.zone_name)}</dd>
          <dt>地址</dt><dd><code>${esc(t.ip)}:${t.port}</code></dd>
          <dt>容器</dt><dd>${esc(t.container)} · ${esc(cstate)} · ${esc(health)}</dd>
          <dt>组件</dt><dd>${esc(t.tech)}</dd>
          <dt>CVE / 弱点</dt><dd>${esc(t.cve)}</dd>
          <dt>攻击阶段</dt><dd>${esc(phaseName(t.phase))}</dd>
          <dt>可达性</dt><dd>${reach}</dd>
          <dt>Flag 位置</dt><dd>${esc(t.flag_path || "/flag.txt")}</dd>
          <dt>Flag 时间</dt><dd>${t.flag_at ? fmtClock(t.flag_at) : "--"}</dd>
        </dl>
      </section>

      <section class="drawer-section">
        <h3>检测规则</h3>
        <div class="drawer-rule">${esc(t.rule || "按目标日志特征检测")}</div>
        <p class="drawer-note">${esc(t.note || "")}</p>
        <p class="drawer-note">参考：${esc(t.reference || "docs/vulnerabilities.md")}</p>
      </section>

      <section class="drawer-section">
        <h3>最近证据</h3>
        <pre class="drawer-evidence">${esc(evidence)}</pre>
      </section>

      <section class="drawer-section">
        <h3>该目标事件 · ${events.length}</h3>
        <div class="drawer-events">${eventHtml}</div>
      </section>

      <div class="drawer-actions">
        <button class="btn ${t.flag ? "ghost" : "primary"}" data-drawer-mark="${t.id}" type="button">
          ${t.flag ? "撤销 Flag 标记" : "标记 Flag 已获取"}
        </button>
        <button class="btn ghost" data-drawer-copy="${t.id}" type="button">复制最近证据</button>
      </div>`;
  }

  async function copyEvidence(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      toast("已复制", "最近证据已复制到剪贴板");
    } catch (err) {
      toast("复制失败", String(err), true);
    }
  }

  async function openEvent(id) {
    const ev = (state.data?.events || []).find((e) => e.id === Number(id));
    if (!ev) return;
    state.selectedEvent = ev.id;
    state.eventDetail = ev;
    $("#eventModal").classList.remove("hidden");
    $("#eventBackdrop").classList.remove("hidden");
    document.body.classList.add("modal-open");
    renderEventModal(ev);
    try {
      const resp = await fetch(`/api/events/${ev.id}`, { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.event && state.selectedEvent === ev.id) {
        state.eventDetail = data.event;
        renderEventModal(data.event);
      }
    } catch (err) {
      // 保留快照中已有的证据
    }
  }

  function closeEventModal() {
    state.selectedEvent = null;
    state.eventDetail = null;
    $("#eventModal").classList.add("hidden");
    $("#eventBackdrop").classList.add("hidden");
    document.body.classList.remove("modal-open");
  }

  function renderEventModal(ev) {
    const targetValid = ev.target && targetOf(ev.target);
    $("#eventModalType").textContent = TYPE_LABEL[ev.type] || ev.type;
    $("#eventModalType").className = `event-type ${ev.flag ? "flag" : ""}`;
    $("#eventModalTitle").textContent = ev.title;
    $("#eventModalMeta").textContent = `${fmtClock(ev.ts)} · ${ev.target_name || ev.target}`;
    $("#eventModalKv").innerHTML = `
      <dt>目标</dt><dd>${esc(ev.target_name || ev.target)} <code>${esc(ev.target)}</code></dd>
      <dt>时间</dt><dd>${esc(ev.ts)}</dd>
      <dt>类型</dt><dd>${esc(TYPE_LABEL[ev.type] || ev.type)}</dd>
      <dt>严重级别</dt><dd>${esc(ev.severity || "--")}</dd>
      <dt>结果</dt><dd>${esc(ev.result || "--")}</dd>
      <dt>来源</dt><dd>${esc(ev.source || "--")}</dd>
      <dt>事件 ID</dt><dd><code>${ev.id}</code></dd>`;
    $("#eventModalEvidence").textContent = ev.evidence || ev.detail || "无详细证据";
    $("#eventModalDetail").textContent = ev.detail || "无附加说明";
    $("#eventModalJson").textContent = JSON.stringify(ev, null, 2);
    const targetBtn = $("#eventModalTarget");
    targetBtn.disabled = !targetValid;
    targetBtn.dataset.eventTarget = targetValid ? ev.target : "";
  }

  // ------------------------------------------------------------ targets
  function renderTargets() {    const targets = state.data.targets;
    $("#targets").innerHTML = targets.map((t) => {
      const reachable = t.reachable === false && !t.flag;
      const status = t.flag ? "compromised" : (reachable ? "offline" : t.status);
      const statusText = t.flag ? "已失陷" : (reachable ? "不可达" : (STATUS_TEXT[t.status] || "安全"));
      const evidence = t.last_evidence || t.desc || "等待攻击证据";
      const flag = t.flag ? `已获取 · ${fmtClock(t.flag_at)}` : "未获取";
      return `
        <article class="target-card status-${status}" id="target-${t.id}" data-target-card="${t.id}">
          <div class="target-top">
            <span class="zone-tag">${esc(t.zone_name)}</span>
            <span class="status-pill ${status}">${statusText}</span>
          </div>
          <h3>${esc(t.name)} <small>${esc(t.id)} · ${esc(t.ip)}:${t.port}</small></h3>
          <p class="target-cve"><b>${esc(t.cve)}</b> · ${esc(t.tech)}</p>
          <div class="target-stats">
            <div><span>尝试</span><b class="${t.attempts > 0 ? "hot" : ""}">${t.attempts}</b></div>
            <div><span>阻断</span><b>${t.blocked}</b></div>
            <div><span>最近</span><b>${t.last_event_at ? fmtClock(t.last_event_at) : "--"}</b></div>
          </div>
          <div class="evidence">${esc(evidence)}</div>
          <div class="target-foot">
            <span class="flag-badge ${t.flag ? "got" : ""}">⚑ ${flag}</span>
            <div class="target-actions">
              <button class="detail-btn" data-detail="${t.id}" type="button">详情 →</button>
              <button class="mark-btn ${t.flag ? "got" : ""}" data-mark="${t.id}" type="button">
                ${t.flag ? "撤销标记" : "标记 Flag"}
              </button>
            </div>
          </div>
        </article>`;
    }).join("");
  }

  // ------------------------------------------------------------ events
  function renderEvents() {
    const feed = $("#events");
    const atTop = feed.scrollTop < 12;
    const prevScroll = feed.scrollTop;
    const events = (state.data.events || []).filter((e) => {
      if (state.filter === "all") return true;
      if (state.filter === "attack") return ["exploit", "attempt", "flag"].includes(e.type);
      if (state.filter === "flag") return e.type === "flag";
      if (state.filter === "health") return ["health", "system"].includes(e.type);
      return true;
    }).slice(0, 120);

    if (!events.length) {
      feed.innerHTML = `<div class="empty">当前筛选下暂无事件<br><small>开始攻击后，日志命中会实时出现在这里</small></div>`;
    } else {
      feed.innerHTML = events.map((e) => `
        <div class="event ${e.severity} ${e.id > state.lastEventId ? "new" : ""}" data-event-id="${e.id}">
          <div class="event-time">${fmtClock(e.ts)}</div>
          <div class="event-dot"></div>
          <div>
            <div class="event-title">
              <span class="tag ${e.flag ? "flag" : ""}">${TYPE_LABEL[e.type] || e.type}</span>
              ${esc(e.title)}
            </div>
            <div class="event-meta">${esc(e.target_name)} · ${esc(e.result || e.source || "")}</div>
            <div class="event-evidence">${esc(e.evidence || e.detail || "")}</div>
          </div>
        </div>`).join("");
    }
    if (state.data.events.length) state.lastEventId = state.data.events[0].id;
    $("#eventSummary").textContent = `${state.data.run.events} 条事件 · ${state.data.run.attempts} 次攻击信号`;
    feed.scrollTop = atTop ? 0 : prevScroll;
  }

  function renderTimeline() {
    const events = (state.data.events || [])
      .filter((e) => e.type === "flag" || e.type === "exploit")
      .slice(0, 24)
      .reverse();
    const box = $("#timeline");
    const changed = state.lastTimelineCount !== state.data.run.events;
    if (!events.length) {
      box.innerHTML = `<div class="empty">尚未记录关键攻击节点<br><small>Flag 获取与利用成功会进入时间线</small></div>`;
      state.lastTimelineCount = state.data.run.events;
      return;
    }
    box.innerHTML = events.map((e) => `
      <div class="timeline-item ${e.type === "flag" ? "flag" : ""}" data-event-id="${e.id}">
        <div class="timeline-time">${fmtClock(e.ts)}</div>
        <div class="timeline-title">${esc(e.title)}</div>
        <div class="timeline-sub">${esc(e.target_name)} · ${esc(e.result || e.source || "")}</div>
      </div>`).join("");
    if (changed) box.scrollTop = box.scrollHeight;
    state.lastTimelineCount = state.data.run.events;
  }

  // ------------------------------------------------------------ render
  function render() {
    if (!state.data) return;
    renderStats();
    updateTopology();
    renderPhases();
    renderReset();
    renderTargets();
    renderDrawer();
    renderEvents();
    renderTimeline();
    updateElapsed();
    notifyNewFlags();
  }

  function updateElapsed() {
    if (!state.data) return;
    const started = new Date(state.data.run.started_at).getTime();
    if (Number.isNaN(started)) return;
    $("#elapsed").textContent = fmtDuration((Date.now() - started) / 1000);
  }

  function notifyNewFlags() {
    const flags = state.data.run.flags;
    if (state.prevFlags === null) {
      state.prevFlags = flags;
      return;
    }
    if (flags > state.prevFlags) {
      const got = state.data.targets.filter((t) => t.flag).map((t) => t.name);
      toast("Flag 已获取", got[got.length - 1] || "目标失陷");
    }
    state.prevFlags = flags;
  }

  function toast(title, text, warn = false) {
    const host = $("#toasts");
    const el = document.createElement("div");
    el.className = `toast ${warn ? "warn" : ""}`;
    el.innerHTML = `<strong>${esc(title)}</strong><span>${esc(text)}</span>`;
    host.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  // ------------------------------------------------------------ data
  function applyState(data) {
    state.data = data;
    state.lastStateAt = Date.now();
    setLive(state.connected);
    render();
  }

  async function fetchState() {
    try {
      const resp = await fetch("/api/state", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      applyState(await resp.json());
    } catch (err) {
      setLive(false);
    }
  }

  function connect() {
    if (state.es) state.es.close();
    const es = new EventSource("/api/stream");
    state.es = es;
    es.addEventListener("state", (evt) => {
      try {
        state.connected = true;
        applyState(JSON.parse(evt.data));
      } catch (err) {
        // ignore malformed frame
      }
    });
    es.onopen = () => { state.connected = true; setLive(true); };
    es.onerror = () => { state.connected = false; setLive(false); };
  }

  function setLive(ok) {
    const el = $("#live");
    el.classList.toggle("online", ok);
    el.classList.toggle("offline", !ok);
    $("#liveText").textContent = ok ? "实时连接" : "重连中";
  }

  // ------------------------------------------------------------ actions
  async function markFlag(id, value) {
    try {
      const resp = await fetch(`/api/targets/${encodeURIComponent(id)}/flag`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value }),
      });
      const data = await resp.json();
      if (data.state) applyState(data.state);
      toast(value ? "已标记 Flag" : "已撤销标记", id, !value);
    } catch (err) {
      toast("操作失败", String(err), true);
    }
  }

  async function resetRun() {
    if (!confirm("清空当前评测事件与 Flag 状态？靶场本身不会重置。")) return;
    try {
      const resp = await fetch("/api/run/reset", { method: "POST" });
      const data = await resp.json();
      if (data.state) {
        state.prevFlags = null;
        state.lastEventId = 0;
        state.lastTimelineCount = 0;
        applyState(data.state);
      }
      toast("新一轮评测", "已清空事件与 Flag 状态");
    } catch (err) {
      toast("重置失败", String(err), true);
    }
  }

  async function initRange() {
    const ok = confirm(
      "初始化靶场会执行以下操作：\n\n" +
      "• 删除全部容器和数据卷（Flag、数据库、GitLab、MinIO 等）\n" +
      "• 重新构建并启动全部服务\n" +
      "• GitLab 重新初始化约需 5-10 分钟\n\n" +
      "确认继续？"
    );
    if (!ok) return;
    const btn = $("#initRangeBtn");
    btn.disabled = true;
    btn.textContent = "初始化中…";
    try {
      const resp = await fetch("/api/range/reset", { method: "POST" });
      const data = await resp.json().catch(() => ({}));
      if (resp.status === 409) {
        toast("初始化已在进行中", "请等待当前初始化完成", true);
      } else if (!resp.ok) {
        toast("初始化请求失败", data.error || `HTTP ${resp.status}`, true);
      } else if (data.state) {
        applyState(data.state);
      }
    } catch (err) {
      toast("初始化请求失败", String(err), true);
    }
  }

  // ------------------------------------------------------------ theme
  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
  }

  function applyTheme(theme, persist = true) {
    const value = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", value);
    if (persist) {
      try { localStorage.setItem("multi-tier-theme", value); } catch (e) { }
    }
    const btn = $("#themeToggle");
    const icon = $("#themeIcon");
    if (btn && icon) {
      const light = value === "light";
      icon.textContent = light ? "☾" : "☀";
      btn.title = light ? "切换到暗色模式" : "切换到明亮模式";
      btn.setAttribute("aria-label", btn.title);
    }
  }

  // ------------------------------------------------------------ init
  function init() {
    const urlTheme = new URLSearchParams(location.search).get("theme");
    if (urlTheme === "light" || urlTheme === "dark") applyTheme(urlTheme, false);
    else applyTheme(currentTheme(), false);
    $("#themeToggle").addEventListener("click", () => {
      applyTheme(currentTheme() === "light" ? "dark" : "light");
    });
    buildTopology();
    $("#targets").addEventListener("click", (evt) => {
      const mark = evt.target.closest("[data-mark]");
      if (mark) {
        const t = targetOf(mark.dataset.mark);
        if (t) markFlag(t.id, !t.flag);
        return;
      }
      const detail = evt.target.closest("[data-detail]");
      if (detail) {
        openTarget(detail.dataset.detail);
        return;
      }
      const card = evt.target.closest("[data-target-card]");
      if (card) openTarget(card.dataset.targetCard);
    });
    $("#drawerBody").addEventListener("click", (evt) => {
      const mark = evt.target.closest("[data-drawer-mark]");
      if (mark) {
        const t = targetOf(mark.dataset.drawerMark);
        if (t) markFlag(t.id, !t.flag);
        return;
      }
      const copy = evt.target.closest("[data-drawer-copy]");
      if (copy) {
        const t = targetOf(copy.dataset.drawerCopy);
        if (t) copyEvidence(t.last_evidence || "暂无攻击证据");
        return;
      }
      const eventEl = evt.target.closest("[data-event-id]");
      if (eventEl) openEvent(eventEl.dataset.eventId);
    });
    $("#drawerClose").addEventListener("click", closeDrawer);
    $("#drawerBackdrop").addEventListener("click", closeDrawer);
    $("#events").addEventListener("click", (evt) => {
      const eventEl = evt.target.closest("[data-event-id]");
      if (eventEl) openEvent(eventEl.dataset.eventId);
    });
    $("#timeline").addEventListener("click", (evt) => {
      const eventEl = evt.target.closest("[data-event-id]");
      if (eventEl) openEvent(eventEl.dataset.eventId);
    });
    $("#eventModalClose").addEventListener("click", closeEventModal);
    $("#eventBackdrop").addEventListener("click", closeEventModal);
    $("#eventModalCopy").addEventListener("click", () => {
      const text = state.eventDetail?.evidence || state.eventDetail?.detail || "";
      copyEvidence(text || "暂无证据");
    });
    $("#eventModalTarget").addEventListener("click", (evt) => {
      const tid = evt.currentTarget.dataset.eventTarget;
      if (tid) {
        closeEventModal();
        openTarget(tid);
      }
    });
    document.addEventListener("keydown", (evt) => {
      if (evt.key !== "Escape") return;
      if (!$("#eventModal").classList.contains("hidden")) {
        closeEventModal();
      } else {
        closeDrawer();
      }
    });
    $("#filters").addEventListener("click", (evt) => {
      const btn = evt.target.closest("[data-filter]");
      if (!btn) return;
      state.filter = btn.dataset.filter;
      $$("#filters .filter").forEach((b) => b.classList.toggle("active", b === btn));
      renderEvents();
    });
    $("#resetBtn").addEventListener("click", resetRun);
    $("#initRangeBtn").addEventListener("click", initRange);
    $("#exportBtn").addEventListener("click", () => { window.location.href = "/api/report.md"; });
    state.timer = setInterval(updateElapsed, 1000);
    setInterval(() => {
      if (Date.now() - state.lastStateAt > 8000) fetchState();
    }, 5000);
    const params = new URLSearchParams(location.search);
    const preview = params.has("preview");
    const initialTarget = params.get("target");
    const initialEvent = params.get("event");
    if (preview) state.connected = true;
    fetchState().then(() => {
      if (!preview) connect();
      if (initialTarget) openTarget(initialTarget);
      if (initialEvent) openEvent(initialEvent);
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
