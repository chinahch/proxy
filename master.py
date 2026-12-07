#!/usr/bin/env python3
import ipaddress
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

CODE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path("/opt/proxyip-scanner") if Path("/opt/proxyip-scanner").exists() else CODE_DIR
RESULTS_DIR = Path(os.environ.get("PROXYIP_RESULTS_DIR", "/root/扫描结果" if Path("/root").exists() else str(DATA_DIR / "results")))
CLUSTER_FILE = Path(os.environ.get("PROXYIP_CLUSTER_FILE", str(DATA_DIR / "cluster.json")))
MASTER_PORT = int(os.environ.get("PROXYIP_MASTER_PORT", "8900"))
ONLINE_TTL = 10.0


def load_cluster_cfg():
    if CLUSTER_FILE.exists():
        try:
            cfg = json.loads(CLUSTER_FILE.read_text(encoding="utf-8"))
            if isinstance(cfg, dict) and cfg.get("token"):
                return cfg
        except Exception:
            pass
    cfg = {"token": os.environ.get("PROXYIP_TOKEN", "").strip() or secrets.token_hex(12)}
    CLUSTER_FILE.parent.mkdir(parents=True, exist_ok=True)
    CLUSTER_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    return cfg


CLUSTER_CFG = load_cluster_cfg()
CLUSTER_TOKEN = os.environ.get("PROXYIP_TOKEN", "").strip() or CLUSTER_CFG["token"]

AGENTS = {}  # id -> dict
STATE = {
    "running": False,
    "task_id": "",
    "task_name": "",
    "saved_path": "",
    "started_at": 0.0,
    "assigned_ids": set(),
    "progress": 0,
    "stage": "空闲",
    "logs": [],
    "log_offset": 0,
    "results": [],
    "stop_flag": False,
    "lock": threading.Lock(),
}


def append_log(line: str):
    with STATE["lock"]:
        STATE["logs"].append(line)
        if len(STATE["logs"]) > 800:
            drop = len(STATE["logs"]) - 800
            STATE["logs"] = STATE["logs"][drop:]
            STATE["log_offset"] += drop


def parse_target_lines(text: str):
    items = []
    for raw in text.splitlines():
        s = raw.strip().split("#")[0].strip()
        if not s:
            continue
        if s.startswith(("http://", "https://")):
            s = urlparse(s).netloc.strip()
        if s:
            # Resolve bare domains (no port, not IP/CIDR) so Master can split IPs & detect IPv6
            if ":" not in s and "/" not in s and "." in s and " " not in s and not s.startswith("."):
                try:
                    ipaddress.ip_address(s)
                except ValueError:
                    try:
                        infos = socket.getaddrinfo(s, None, type=socket.SOCK_STREAM)
                        resolved = list(dict.fromkeys(info[4][0].split("%")[0] for info in infos))
                        if resolved:
                            items.extend(resolved)
                            continue
                    except Exception:
                        pass
            items.append(s)
    return list(dict.fromkeys(items))


def split_cidrs_for_workers(items: list, worker_count: int) -> list:
    if worker_count <= 1 or len(items) >= worker_count:
        return items
    expanded = []
    for s in items:
        try:
            net = ipaddress.ip_network(s, strict=False)
            if net.num_addresses > 1:
                needed = max(2, worker_count - len(items) + 1)
                add_bits = 0
                while (1 << add_bits) < needed and (net.prefixlen + add_bits) < net.max_prefixlen:
                    add_bits += 1
                new_prefix = min(net.max_prefixlen, net.prefixlen + add_bits)
                subs = list(net.subnets(new_prefix=new_prefix))
                if len(subs) <= 1024:
                    expanded.extend(str(sub) for sub in subs)
                    continue
        except ValueError:
            pass
        expanded.append(s)
    return expanded


def split_ports_for_workers(ports_str: str, worker_count: int):
    if worker_count <= 1:
        return [ports_str]
    s = (ports_str or "1-65535").strip()
    if "," not in s and "-" in s:
        a, b = s.split("-", 1)
        if a.strip().isdigit() and b.strip().isdigit():
            lo, hi = int(a.strip()), int(b.strip())
            if 1 <= lo <= hi <= 65535 and (hi - lo + 1) >= worker_count:
                total = hi - lo + 1
                chunks = []
                cur = lo
                for i in range(worker_count):
                    size = total // worker_count + (1 if i < total % worker_count else 0)
                    end = cur + size - 1
                    chunks.append(f"{cur}" if cur == end else f"{cur}-{end}")
                    cur = end + 1
                return chunks
    parts = [p.strip() for p in s.split(",") if p.strip()]
    if len(parts) >= worker_count:
        buckets = [[] for _ in range(worker_count)]
        for idx, p in enumerate(parts):
            buckets[idx % worker_count].append(p)
        return [",".join(b) for b in buckets if b]
    return [s]


def is_v6_target(s: str) -> bool:
    if s.startswith("["):
        return True
    try:
        return ipaddress.ip_network(s, strict=False).version == 6
    except ValueError:
        if ":" in s:
            host, _ = s.rsplit(":", 1)
            try:
                return ipaddress.ip_address(host).version == 6
            except ValueError:
                pass
    return False


def plan_assignments(targets_text: str, ports_str: str, ready_agents: list):
    raw_items = parse_target_lines(targets_text)
    if not raw_items or not ready_agents:
        return []

    v6_items = [x for x in raw_items if is_v6_target(x)]
    other_items = [x for x in raw_items if not is_v6_target(x)]
    v6_agents = [a for a in ready_agents if a.get("has_v6", True)] or ready_agents

    # Pure IPv6 batch: use v6-capable agents (and split ports if fewer targets than v6 agents)
    if v6_items and not other_items:
        items = split_cidrs_for_workers(v6_items, len(v6_agents))
        if len(items) >= len(v6_agents):
            buckets = [[] for _ in range(len(v6_agents))]
            for idx, item in enumerate(items):
                buckets[idx % len(v6_agents)].append(item)
            return [(v6_agents[i], "\n".join(buckets[i]), ports_str) for i in range(len(v6_agents)) if buckets[i]]
        port_chunks = split_ports_for_workers(ports_str, len(v6_agents))
        if len(port_chunks) > 1:
            all_v6 = "\n".join(items)
            return [(v6_agents[i], all_v6, port_chunks[i]) for i in range(len(port_chunks))]
        return [(v6_agents[i], items[i], ports_str) for i in range(len(items))]

    # Mixed or IPv4-only batch
    n = len(ready_agents)
    items = split_cidrs_for_workers(raw_items, n)
    if len(items) >= n:
        buckets = {a["id"]: [] for a in ready_agents}
        for idx, item in enumerate(other_items):
            buckets[ready_agents[idx % n]["id"]].append(item)
        for idx, item in enumerate(v6_items):
            buckets[v6_agents[idx % len(v6_agents)]["id"]].append(item)
        # If CIDR splitting expanded items, fallback to even spread
        if len(items) > len(raw_items):
            buckets = {a["id"]: [] for a in ready_agents}
            for idx, item in enumerate(items):
                pool = v6_agents if is_v6_target(item) else ready_agents
                buckets[pool[idx % len(pool)]["id"]].append(item)
        return [(a, "\n".join(buckets[a["id"]]), ports_str) for a in ready_agents if buckets[a["id"]]]

    port_chunks = split_ports_for_workers(ports_str, n)
    if len(port_chunks) > 1 and not v6_items:
        all_targets = "\n".join(items)
        return [(ready_agents[i], all_targets, port_chunks[i]) for i in range(len(port_chunks))]

    return [(ready_agents[i], items[i], ports_str) for i in range(len(items))]


def serialize_agents_locked():
    now = time.time()
    out = []
    for ag in AGENTS.values():
        online = (now - ag["last_seen"]) <= ONLINE_TTL
        if not online:
            status_text = "离线"
        elif not ag.get("enabled", True):
            status_text = "已禁用"
        elif ag["running"]:
            status_text = "扫描中"
        else:
            status_text = "在线空闲"
        out.append({
            "id": ag["id"],
            "name": ag["name"],
            "hostname": ag["hostname"],
            "ip": ag["ip"],
            "online": online,
            "enabled": ag.get("enabled", True),
            "has_masscan": ag.get("has_masscan", True),
            "busy": ag["running"],
            "status_text": status_text,
            "progress": ag["progress"],
            "stage": ag["stage"] if online else "连接超时",
            "hits": len(ag.get("results") or []),
        })
    out.sort(key=lambda x: (
        0 if x["online"] else 1,
        0 if ("主节点" in x["name"] or x["ip"] == "127.0.0.1") else 1,
        x["name"].lower(),
    ))
    return out


def sanitize_batch_name(name: str) -> str:
    cleaned = "".join(c for c in (name or "").strip() if c not in '/\\:*?"<>|\r\n\t')
    return cleaned.strip(". ") or time.strftime("scan_%Y%m%d_%H%M%S")


def _disp_width(s: str) -> int:
    return sum(2 if ord(ch) > 127 else 1 for ch in s)


def _pad_cell(s: str, width: int, align: str = "left") -> str:
    pad = max(0, width - _disp_width(s))
    return (" " * pad + s) if align == "right" else (s + " " * pad)


def format_txt_lines(results: list) -> list:
    if not results:
        return []
    headers = ["IP及端口", "TCP延迟", "代理耗时", "出口IP", "地区", "ASN", "来源节点"]
    aligns = ["left", "right", "right", "left", "left", "right", "left"]
    min_spans = [24, 16, 16, 24, 8, 16, 24]
    rows = []
    for r in results:
        tcp_str = f"{r['tcp_ms']} ms" if r.get("tcp_ms") is not None else "-"
        lat_str = f"{r.get('latency_ms', '-')} ms"
        rows.append([
            str(r.get("target", "")),
            tcp_str,
            lat_str,
            str(r.get("exit_ip", "")),
            str(r.get("colo", "")),
            str(r.get("asn", "")),
            str(r.get("node", "")),
        ])
    spans = []
    for i in range(len(headers)):
        mw = max(_disp_width(headers[i]), max(_disp_width(row[i]) for row in rows))
        span = ((mw + 3 + 7) // 8) * 8
        spans.append(max(min_spans[i], span))
    border = "+" + "+".join("-" * (sp - 1) for sp in spans) + "+"
    header_line = "|" + "|".join(" " + _pad_cell(headers[i], spans[i] - 3, aligns[i]) + "\t" for i in range(len(headers))) + "|"
    out = [f"有效 ProxyIP 扫描结果（{len(results)}条）", "", border, header_line, border]
    for row in rows:
        out.append("|" + "|".join(" " + _pad_cell(row[i], spans[i] - 3, aligns[i]) + "\t" for i in range(len(headers))) + "|")
    out.append(border)
    return out


def save_cluster_results_locked():
    name = STATE.get("task_name")
    if not name:
        return
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    txt_path = RESULTS_DIR / f"{name}.txt"
    json_path = RESULTS_DIR / f"{name}.json"
    tmp_txt = RESULTS_DIR / f".{name}.txt.tmp"
    tmp_json = RESULTS_DIR / f".{name}.json.tmp"
    lines = format_txt_lines(STATE["results"])
    tmp_txt.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    tmp_json.write_text(json.dumps(STATE["results"], ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp_txt, txt_path)
    os.replace(tmp_json, json_path)
    STATE["saved_path"] = str(txt_path)


def recompute_cluster_progress_locked():
    if not STATE["running"] or not STATE["assigned_ids"]:
        return
    now = time.time()
    assigned = [AGENTS[aid] for aid in STATE["assigned_ids"] if aid in AGENTS]
    if not assigned:
        STATE["running"] = False
        STATE["stage"] = "节点已全部离线或移除"
        return

    merged = {}
    still_running = False
    prog_sum = 0
    for ag in assigned:
        online = (now - ag["last_seen"]) <= ONLINE_TTL
        has_pending_start = any(c.get("type") == "start" and c.get("task_id") == STATE["task_id"] for c in ag.get("pending_cmds") or [])
        just_started = (now - STATE.get("started_at", 0.0)) < 6.0 and ag.get("task_id") != STATE["task_id"]
        if online and (ag["running"] or has_pending_start or just_started):
            still_running = True
        prog_sum += ag["progress"] if ag.get("task_id") == STATE["task_id"] else 0
        if ag.get("task_id") == STATE["task_id"]:
            for item in ag.get("results") or []:
                t = item.get("target")
                if not t:
                    continue
                prev = merged.get(t)
                if prev is None or item.get("latency_ms", 999999) < prev.get("latency_ms", 999999):
                    merged[t] = {**item, "node": ag["name"]}

    STATE["results"] = sorted(
        merged.values(),
        key=lambda x: (x.get("tcp_ms") if x.get("tcp_ms") is not None else x.get("latency_ms", 999999), x.get("latency_ms", 999999)),
    )
    if STATE["results"]:
        save_cluster_results_locked()
    avg_prog = int(prog_sum / max(1, len(assigned)))
    if still_running:
        active_cnt = sum(1 for ag in assigned if ag["running"] and (now - ag["last_seen"]) <= ONLINE_TTL)
        STATE["progress"] = avg_prog
        STATE["stage"] = f"集群扫描中：{active_cnt}/{len(assigned)} 个 Agent 运行中 · 已汇总命中 {len(STATE['results'])} 个"
    else:
        STATE["running"] = False
        save_cluster_results_locked()
        if STATE["stop_flag"]:
            STATE["stage"] = f"已停止 · 已保存至 {STATE.get('saved_path', '')}"
        else:
            STATE["progress"] = 100
            STATE["stage"] = f"集群扫描完成 · 共命中 {len(STATE['results'])} 个 · 已保存至 {STATE.get('saved_path', '')}"


HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxyIP Agent 集群调度面板</title>
<style>
  :root{--bg:#0b1120;--card:#131c31;--bd:#24324d;--tx:#e2e8f0;--mut:#94a3b8;--pri:#0ea5e9;--pri-h:#0284c7;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444}
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--tx);margin:0;padding:24px}
  .wrap{max-width:1160px;margin:0 auto}
  h1{font-size:21px;margin:0 0 16px;color:#38bdf8;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .badge{padding:3px 10px;border-radius:999px;font-size:12px;background:#0c4a6e;color:#7dd3fc;font-weight:500}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:16px}
  label{display:flex;justify-content:space-between;align-items:center;font-size:13px;color:var(--mut);margin-bottom:8px;gap:8px;flex-wrap:wrap}
  textarea,input{width:100%;background:#090e1a;color:#f8fafc;border:1px solid var(--bd);border-radius:8px;padding:9px 12px;font-family:ui-monospace,Consolas,monospace;font-size:13px;outline:none;transition:border-color .15s}
  textarea:focus,input:focus{border-color:var(--pri)}
  textarea{min-height:104px;resize:vertical}
  .row{display:grid;grid-template-columns:1.1fr 1.2fr 1fr 1fr;gap:12px;margin-top:12px}
  .cmd-box{display:flex;gap:10px;align-items:center;margin-bottom:12px;background:#090e1a;border:1px solid var(--bd);border-radius:8px;padding:8px 12px}
  .cmd-box code{flex:1;font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#7dd3fc;word-break:break-all}
  @media(max-width:800px){.row{grid-template-columns:1fr}}
  .chips{display:flex;gap:6px;flex-wrap:wrap}
  .chip{background:#1e293b;color:#cbd5e1;border:1px solid #334155;border-radius:6px;padding:3px 8px;font-size:11px;cursor:pointer}
  .chip:hover{border-color:var(--pri);color:#fff}
  .btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap;align-items:center}
  button{border:0;border-radius:8px;padding:9px 15px;font-weight:600;cursor:pointer;font-size:13px;transition:transform .08s,opacity .15s}
  button:active{transform:scale(.97)}
  .primary{background:var(--pri);color:#fff}.primary:hover{background:var(--pri-h)}.primary:disabled{opacity:.45;cursor:not-allowed}
  .danger{background:#dc2626;color:#fff}.danger:hover{background:#b91c1c}.danger:disabled{opacity:.45;cursor:not-allowed}
  .ghost{background:#1e293b;color:#e2e8f0;border:1px solid #334155}.ghost:hover{background:#293548}
  .sm{padding:5px 9px;font-size:12px}
  .prog-wrap{margin-top:14px;background:#090e1a;border:1px solid var(--bd);border-radius:999px;height:10px;overflow:hidden}
  .prog-bar{height:100%;width:0%;background:linear-gradient(90deg,#0284c7,#38bdf8);transition:width .25s ease}
  .prog-meta{display:flex;justify-content:space-between;font-size:12px;color:var(--mut);margin-top:6px}
  pre{background:#090e1a;border:1px solid var(--bd);border-radius:8px;padding:12px;height:220px;overflow:auto;font-size:12px;line-height:1.5;margin:0;white-space:pre-wrap;font-family:ui-monospace,Consolas,monospace}
  table{width:100%;border-collapse:collapse;font-size:13px;font-family:ui-monospace,Consolas,monospace}
  th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--bd);vertical-align:middle}
  th{color:var(--mut);font-weight:600}
  tbody tr.copyable{cursor:pointer;transition:background .1s}
  tbody tr.copyable:hover{background:#1a2742}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
  .dot-ok{background:var(--ok)}.dot-busy{background:var(--warn)}.dot-off{background:var(--err)}
  .mini-prog{width:70px;height:6px;background:#090e1a;border:1px solid var(--bd);border-radius:999px;overflow:hidden;display:inline-block;vertical-align:middle;margin-right:6px}
  .mini-bar{height:100%;background:var(--pri)}
  .toast{position:fixed;right:20px;bottom:20px;background:#0284c7;color:#fff;padding:10px 16px;border-radius:8px;font-size:13px;font-weight:500;opacity:0;transform:translateY(8px);transition:all .2s;pointer-events:none;z-index:99}
  .toast.show{opacity:1;transform:translateY(0)}
</style>
</head>
<body>
<div class="wrap">
  <h1>ProxyIP Agent 集群调度面板 <span class="badge">反向 Agent · 免开端口 · 面板直控更新/卸载</span></h1>

  <div class="card">
    <label>
      <span>新服务器一键接入命令（在任意新 Linux VPS 的 root 下执行，无需开放 8899 端口，自动连接主控）</span>
      <span class="chips"><span>集群 Token: <b id="tokenTxt">__TOKEN__</b></span></span>
    </label>
    <div class="cmd-box">
      <code id="joinCmd"></code>
      <button class="primary sm" onclick="copyJoinCmd()">复制命令</button>
    </div>

    <label>
      <span>已连接 Agent 节点 (<b id="onlineCount">0</b>/<b id="totalNodes">0</b> 在线) — 任务会自动按在线节点数平摊</span>
      <span class="chips">
        <span class="chip" onclick="updateAllNodes()">一键更新全部节点</span>
        <span class="chip" onclick="updateMaster()">更新主控面板</span>
      </span>
    </label>
    <table>
      <thead><tr><th>节点名称</th><th>IP / 主机名</th><th>状态</th><th>进度 / 阶段</th><th>命中</th><th>远程控制</th></tr></thead>
      <tbody id="nodeBody"></tbody>
    </table>
  </div>

  <div class="card">
    <label>
      <span>目标列表（单 IP / 多 IP / CIDR / IP:Port，自动平摊给在线 Agent，Ctrl+Enter 快速开始）</span>
      <span class="chips">
        <span class="chip" onclick="setPorts('1-65535')">全端口 1-65535</span>
        <span class="chip" onclick="setPorts('443,2053,2083,2087,2096,8443')">CF 常用 TLS 端口</span>
        <span class="chip" onclick="document.getElementById('targets').value=''">清空</span>
      </span>
    </label>
    <textarea id="targets" placeholder="例如:&#10;104.21.0.0/22&#10;2606:4700:4407:4cf6:3e2a:23ed:2832:1bec:443"></textarea>
    <div class="row">
      <div><label>批次备注名称 (保存到 /root/扫描结果)</label><input id="batchName" placeholder="例如: LAX"></div>
      <div><label>端口范围</label><input id="ports" value="1-65535"></div>
      <div><label>单节点 masscan 速率 (pps)</label><input id="rate" type="number" value="10000"></div>
      <div><label>单节点 TLS/HTTP 并发</label><input id="conc" type="number" value="150"></div>
    </div>
    <div class="btns">
      <button id="startBtn" class="primary" onclick="startCluster()">开始集群扫描</button>
      <button id="stopBtn" class="danger" onclick="stopCluster()" disabled>停止全部节点</button>
      <button class="ghost" onclick="copyValid()">复制全部有效 IP:Port</button>
      <button class="ghost" onclick="exportTxt()">导出 TXT</button>
    </div>
    <div class="prog-wrap"><div id="progBar" class="prog-bar"></div></div>
    <div class="prog-meta"><span id="stageTxt">空闲</span><span id="pctTxt">0%</span></div>
  </div>

  <div class="card">
    <label><span>集群汇总有效 ProxyIP (<b id="hitCount">0</b>) — 已自动去重并按延迟排序</span><span style="font-size:12px">点击单元格可复制对应内容</span></label>
    <table>
      <thead><tr><th>IP:Port</th><th>TCPing 延迟</th><th>代理耗时</th><th>出口 IP</th><th>地区 / ASN</th><th>来源节点</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>

  <div class="card">
    <label><span>集群实时日志</span><span class="chip" onclick="document.getElementById('logs').textContent=''">清屏</span></label>
    <pre id="logs"></pre>
  </div>
</div>
<div id="toast" class="toast"></div>

<script>
const CLUSTER_TOKEN = "__TOKEN__";
let lastResults = [];
let lastResultsSig = '';
let logCursor = 0;
let timer = null;

document.getElementById('joinCmd').textContent = `curl -sSL "${location.origin}/join.sh?token=${CLUSTER_TOKEN}" | bash -s -- 节点名称`;

function toast(msg){
  const el = document.getElementById('toast');
  el.textContent = msg; el.classList.add('show');
  clearTimeout(toast._t); toast._t = setTimeout(()=>el.classList.remove('show'), 1800);
}
function copyJoinCmd(){
  copyText(document.getElementById('joinCmd').textContent, '已复制一键接入命令，在新服务器 root 下执行即可');
}
function setPorts(v){ document.getElementById('ports').value = v; toast('端口已切换为 ' + v); }
function esc(s){ return String(s||'').replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
document.getElementById('targets').addEventListener('keydown', e=>{
  if((e.ctrlKey || e.metaKey) && e.key === 'Enter') startCluster();
});

function renderNodes(nodes){
  const nb = document.getElementById('nodeBody');
  document.getElementById('totalNodes').textContent = nodes.length;
  document.getElementById('onlineCount').textContent = nodes.filter(n=>n.online).length;
  if(!nodes.length){
    nb.innerHTML = '<tr><td colspan="6" style="color:var(--mut);text-align:center">暂无在线 Agent，请复制上方一键命令到服务器执行</td></tr>';
    return;
  }
  nb.innerHTML = nodes.map(n=>{
    const dot = (!n.online || !n.enabled) ? 'dot-off' : (n.busy ? 'dot-busy' : 'dot-ok');
    const rmBtn = n.online
      ? `<button class="danger sm" onclick="nodeCmd('${esc(n.id)}','uninstall','${esc(n.name)}')">卸载</button>`
      : `<button class="ghost sm" onclick="delNode('${esc(n.id)}')">移除</button>`;
    const tag = n.has_masscan === false
      ? ' <span style="background:#7f1d1d;color:#fca5a5;padding:1px 6px;border-radius:4px;font-size:11px;margin-left:4px">无masscan</span>'
      : '';
    return `<tr>
      <td><b>${esc(n.name)}</b>${tag}</td>
      <td>${esc(n.ip)} (${esc(n.hostname)})</td>
      <td><span class="dot ${dot}"></span>${esc(n.status_text)}</td>
      <td><span class="mini-prog"><span class="mini-bar" style="width:${n.progress||0}%"></span></span>${n.progress||0}% · ${esc(n.stage||'')}</td>
      <td>${n.hits||0}</td>
      <td style="display:flex;gap:6px;flex-wrap:wrap">
        <button class="ghost sm" onclick="toggleNode('${esc(n.id)}')">${n.enabled?'禁用':'启用'}</button>
        <button class="ghost sm" ${n.online?'':'disabled'} onclick="nodeCmd('${esc(n.id)}','update','${esc(n.name)}')">更新</button>
        ${rmBtn}
      </td>
    </tr>`;
  }).join('');
}

async function nodeCmd(id, type, name){
  if(type === 'uninstall' && !confirm(`确定要远程卸载节点 [${name}] 吗？将清理其服务和文件！`)) return;
  const res = await fetch('/api/nodes/command',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id, type})});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '操作失败');
  toast(type === 'uninstall' ? `已下发卸载指令至 ${name}` : `已下发更新指令至 ${name}`);
  schedulePoll(500);
}

async function updateAllNodes(){
  const res = await fetch('/api/nodes/update_all',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '操作失败');
  toast(`已向 ${d.count} 个在线节点下发更新`);
  schedulePoll(500);
}

async function updateMaster(){
  if(!confirm('将从 GitHub 拉取最新代码并重启主控面板，确定继续？')) return;
  toast('正在更新主控面板...');
  const res = await fetch('/api/master/update',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '更新失败');
  toast('主控更新完成，正在重启，2秒后自动刷新...');
  setTimeout(()=>location.reload(), 2500);
}

async function toggleNode(id){
  await fetch('/api/nodes/toggle',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
  schedulePoll(200);
}

async function delNode(id){
  await fetch('/api/nodes/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
  toast('已移除离线记录');
  schedulePoll(200);
}

async function startCluster(){
  const targets = document.getElementById('targets').value.trim();
  if(!targets) return toast('请先输入目标 IP 或 CIDR');
  document.getElementById('logs').textContent = '';
  logCursor = 0; lastResultsSig = '';
  const res = await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    name: document.getElementById('batchName').value.trim(),
    targets,
    ports: document.getElementById('ports').value.trim() || '1-65535',
    rate: Number(document.getElementById('rate').value)||10000,
    concurrency: Number(document.getElementById('conc').value)||150
  })});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '启动失败');
  toast('已分发任务到 ' + d.dispatched + ' 个 Agent');
  schedulePoll(300);
}

async function stopCluster(){
  await fetch('/api/stop',{method:'POST'});
  toast('正在停止所有节点...');
  schedulePoll(300);
}

function copyText(txt, msg){
  if(navigator.clipboard && window.isSecureContext){
    navigator.clipboard.writeText(txt).then(()=>toast(msg));
  } else {
    const ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); document.body.removeChild(ta);
    toast(msg);
  }
}
function copyValid(){
  if(!lastResults.length) return toast('暂无有效结果');
  copyText(lastResults.map(x=>x.target).join('\n'), '已复制 ' + lastResults.length + ' 条结果');
}
function dispW(s){ let w=0; for(const ch of String(s||'')) w += ch.charCodeAt(0) > 127 ? 2 : 1; return w; }
function padCell(s, w, align){ const p = Math.max(0, w - dispW(s)); return align === 'right' ? ' '.repeat(p) + s : s + ' '.repeat(p); }
function exportTxt(){
  if(!lastResults.length) return toast('暂无有效结果');
  const bn = document.getElementById('batchName').value.trim();
  const headers = ['IP及端口', 'TCP延迟', '代理耗时', '出口IP', '地区', 'ASN', '来源节点'];
  const aligns = ['left', 'right', 'right', 'left', 'left', 'right', 'left'];
  const minSpans = [24, 16, 16, 24, 8, 16, 24];
  const rows = lastResults.map(x=>[
    String(x.target || ''),
    x.tcp_ms != null ? x.tcp_ms + ' ms' : '-',
    (x.latency_ms != null ? x.latency_ms : '-') + ' ms',
    String(x.exit_ip || ''),
    String(x.colo || ''),
    String(x.asn || ''),
    String(x.node || '')
  ]);
  const spans = headers.map((h, i)=>{
    const mw = Math.max(dispW(h), ...rows.map(r=>dispW(r[i])));
    return Math.max(minSpans[i], Math.ceil((mw + 3) / 8) * 8);
  });
  const border = '+' + spans.map(sp=>'-'.repeat(sp - 1)).join('+') + '+';
  const fmtRow = (r)=>'|' + r.map((v, i)=>' ' + padCell(v, spans[i] - 3, aligns[i]) + '\t').join('|') + '|';
  const lines = [`有效 ProxyIP 扫描结果（${lastResults.length}条）`, '', border, fmtRow(headers), border];
  for(const r of rows) lines.push(fmtRow(r));
  lines.push(border);
  const blob = new Blob([lines.join('\n') + '\n'], {type:'text/plain'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = (bn || 'proxyip_cluster_valid') + '.txt'; a.click();
}

function schedulePoll(ms){ clearTimeout(timer); timer = setTimeout(poll, ms); }

async function poll(){
  let nextMs = 1500;
  try{
    const res = await fetch('/api/status?since=' + logCursor);
    const d = await res.json();
    document.getElementById('startBtn').disabled = d.running;
    document.getElementById('stopBtn').disabled = !d.running;
    document.getElementById('progBar').style.width = (d.progress || 0) + '%';
    document.getElementById('pctTxt').textContent = (d.progress || 0) + '%';
    document.getElementById('stageTxt').textContent = d.stage || '空闲';
    nextMs = d.running ? 800 : 1500;

    renderNodes(d.nodes || []);

    if(d.logs && d.logs.length){
      const el = document.getElementById('logs');
      el.textContent += (el.textContent ? '\n' : '') + d.logs.join('\n');
      el.scrollTop = el.scrollHeight;
    }
    logCursor = d.next_since || logCursor;

    const results = d.results || [];
    lastResults = results;
    document.getElementById('hitCount').textContent = results.length;
    const sig = results.map(r=>r.target+':'+r.latency_ms).join('|');
    if(sig !== lastResultsSig){
      lastResultsSig = sig;
      const tb = document.getElementById('tbody');
      tb.innerHTML = '';
      for(const r of results){
        const tr = document.createElement('tr');
        tr.className = 'copyable';
        const region = ((r.colo||'') + ' ' + (r.asn||'')).trim();
        const tcpStr = r.tcp_ms != null ? r.tcp_ms + ' ms' : '-';
        const cells = [
          {html: `<b>${esc(r.target)}</b>`, val: r.target},
          {html: tcpStr, val: r.target},
          {html: `${r.latency_ms} ms`, val: r.target},
          {html: esc(r.exit_ip), val: r.exit_ip},
          {html: esc(region), val: region},
          {html: esc(r.node||''), val: r.node||''},
        ];
        for(const c of cells){
          const td = document.createElement('td');
          td.innerHTML = c.html;
          td.onclick = ()=>{ if(c.val) copyText(c.val, '已复制 ' + c.val); };
          tr.appendChild(td);
        }
        tb.appendChild(tr);
      }
    }
  }catch(e){}
  schedulePoll(nextMs);
}

poll();
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def check_agent_token(self, parsed_query=""):
        hdr = self.headers.get("X-Token", "").strip()
        if hdr == CLUSTER_TOKEN:
            return True
        if parsed_query:
            qs = parse_qs(parsed_query)
            if qs.get("token", [""])[0].strip() == CLUSTER_TOKEN:
                return True
        self.send_json(401, {"error": "invalid cluster token"})
        return False

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = HTML.replace("__TOKEN__", CLUSTER_TOKEN).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/join.sh":
            if not self.check_agent_token(parsed.query):
                return
            host = self.headers.get("Host", f"127.0.0.1:{MASTER_PORT}").strip()
            master_url = f"http://{host}"
            script = f"""#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行 (sudo bash)"
  exit 1
fi

NODE_NAME="${{1:-$(hostname)}}"
MASTER_URL="{master_url}"
CLUSTER_TOKEN="{CLUSTER_TOKEN}"
INSTALL_DIR="/opt/proxyip-scanner"

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl masscan python3 >/dev/null
  apt-get install -y -qq libpcap0.8 >/dev/null 2>&1 || apt-get install -y -qq libpcap0.8t64 >/dev/null 2>&1 || apt-get install -y -qq libpcap-dev >/dev/null 2>&1 || true
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache bash curl masscan libpcap libpcap-dev python3 >/dev/null
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q curl masscan libpcap python3 >/dev/null
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q curl masscan libpcap python3 >/dev/null
else
  echo "未识别的包管理器，请手动安装 curl masscan libpcap python3"
  exit 1
fi

mkdir -p "${{INSTALL_DIR}}/results"
curl -sSL -H "X-Token: ${{CLUSTER_TOKEN}}" "${{MASTER_URL}}/raw/scan.py" -o "${{INSTALL_DIR}}/scan.py"
curl -sSL -H "X-Token: ${{CLUSTER_TOKEN}}" "${{MASTER_URL}}/raw/agent.py" -o "${{INSTALL_DIR}}/agent.py"
chmod +x "${{INSTALL_DIR}}/scan.py" "${{INSTALL_DIR}}/agent.py"
ln -sf "${{INSTALL_DIR}}/scan.py" /usr/local/bin/proxyip-scan

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat >/etc/systemd/system/proxyip-agent.service <<EOF
[Unit]
Description=ProxyIP Distributed Scanner Agent
After=network.target

[Service]
Type=simple
LimitNOFILE=65535
Environment="MASTER_URL=${{MASTER_URL}}"
Environment="CLUSTER_TOKEN=${{CLUSTER_TOKEN}}"
Environment="NODE_NAME=${{NODE_NAME}}"
ExecStart=/usr/bin/python3 -u ${{INSTALL_DIR}}/agent.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now proxyip-agent.service
  systemctl restart proxyip-agent.service
elif command -v rc-service >/dev/null 2>&1; then
  cat >/etc/init.d/proxyip-agent <<EOF
#!/sbin/openrc-run
name="proxyip-agent"
description="ProxyIP Distributed Scanner Agent"
command="/usr/bin/python3"
command_args="-u ${{INSTALL_DIR}}/agent.py"
command_background=true
pidfile="/run/proxyip-agent.pid"
output_log="/var/log/proxyip-agent.log"
error_log="/var/log/proxyip-agent.log"

start_pre() {{
  export MASTER_URL="${{MASTER_URL}}"
  export CLUSTER_TOKEN="${{CLUSTER_TOKEN}}"
  export NODE_NAME="${{NODE_NAME}}"
  ulimit -n 65535 2>/dev/null || true
}}
EOF
  chmod +x /etc/init.d/proxyip-agent
  rc-update add proxyip-agent default >/dev/null 2>&1 || true
  rc-service proxyip-agent restart
else
  pkill -f "${{INSTALL_DIR}}/agent.py" >/dev/null 2>&1 || true
  MASTER_URL="${{MASTER_URL}}" CLUSTER_TOKEN="${{CLUSTER_TOKEN}}" NODE_NAME="${{NODE_NAME}}" nohup /usr/bin/python3 -u "${{INSTALL_DIR}}/agent.py" >/var/log/proxyip-agent.log 2>&1 &
fi

echo ""
echo "[✓] ProxyIP Agent 安装并上线完成！"
echo "    - 节点名称: ${{NODE_NAME}}"
echo "    - 主控面板: ${{MASTER_URL}}"
IFACE_ARG=""
if [ -z "$(ip -4 route show default 2>/dev/null || true)" ]; then
  DEV="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{{for(i=1;i<=NF;i++) if($i=="dev") {{print $(i+1); exit}}}}' || true)"
  [ -n "${{DEV}}" ] && IFACE_ARG="--interface ${{DEV}}"
fi
if masscan 1.1.1.1 -p 443 --rate 100 --wait 0 ${{IFACE_ARG}} >/dev/null 2>&1; then
  echo "    - [✓] masscan 权限检测通过（支持 1-65535 全端口极速扫描）"
else
  echo "    - [!] 警告: 当前机器不支持 masscan 原始发包（可能为受限 LXC/OpenVZ 容器），仅适合扫少端口或 IP:Port，不建议用于 1-65535 全端口扫描！"
fi
"""
            body = script.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path in ("/raw/scan.py", "/raw/agent.py"):
            if not self.check_agent_token(parsed.query):
                return
            fname = parsed.path.split("/")[-1]
            fpath = CODE_DIR / fname
            if not fpath.exists():
                fpath = DATA_DIR / fname
            if not fpath.exists():
                return self.send_json(404, {"error": "file not found"})
            body = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/status":
            qs = parse_qs(parsed.query)
            try:
                since = max(0, int(qs.get("since", ["0"])[0]))
            except ValueError:
                since = 0
            with STATE["lock"]:
                recompute_cluster_progress_locked()
                base = STATE["log_offset"]
                total_len = base + len(STATE["logs"])
                rel = max(0, since - base)
                delta = STATE["logs"][rel:] if rel < len(STATE["logs"]) else []
                now = time.time()
                any_busy = any(ag["running"] and (now - ag["last_seen"]) <= ONLINE_TTL for ag in AGENTS.values())
                return self.send_json(200, {
                    "running": STATE["running"] or any_busy,
                    "progress": STATE["progress"],
                    "stage": STATE["stage"],
                    "logs": delta,
                    "next_since": total_len,
                    "results": STATE["results"],
                    "nodes": serialize_agents_locked(),
                })
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        ln = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(ln) if ln else b"{}"
        data = json.loads(raw.decode("utf-8"))

        if parsed.path == "/api/agent/heartbeat":
            if not self.check_agent_token(parsed.query):
                return
            aid = str(data.get("id", "")).strip()
            if not aid:
                return self.send_json(400, {"error": "missing agent id"})
            incoming_logs = data.get("logs") or []
            cmd_to_send = None
            with STATE["lock"]:
                ag = AGENTS.get(aid)
                if not ag:
                    ag = {
                        "id": aid,
                        "name": str(data.get("name") or aid),
                        "hostname": str(data.get("hostname") or ""),
                        "ip": str(data.get("ip") or self.client_address[0]),
                        "has_v6": bool(data.get("has_v6", True)),
                        "has_masscan": bool(data.get("has_masscan", True)),
                        "enabled": True,
                        "pending_cmds": [],
                    }
                    AGENTS[aid] = ag
                else:
                    ag["name"] = str(data.get("name") or ag["name"])
                    ag["hostname"] = str(data.get("hostname") or ag["hostname"])
                    ag["ip"] = str(data.get("ip") or ag["ip"])
                    if "has_v6" in data:
                        ag["has_v6"] = bool(data["has_v6"])
                    if "has_masscan" in data:
                        ag["has_masscan"] = bool(data["has_masscan"])
                ag["last_seen"] = time.time()
                ag["running"] = bool(data.get("running", False))
                ag["task_id"] = str(data.get("task_id", ""))
                ag["progress"] = int(data.get("progress", 0))
                ag["stage"] = str(data.get("stage", "空闲"))
                ag["results"] = data.get("results") or []
                if ag["pending_cmds"]:
                    cmd_to_send = ag["pending_cmds"].pop(0)
                    if cmd_to_send.get("type") == "uninstall":
                        AGENTS.pop(aid, None)
                        STATE["assigned_ids"].discard(aid)
                recompute_cluster_progress_locked()
            for line in incoming_logs:
                append_log(f"[{ag['name']}] {line}")
            return self.send_json(200, {"ok": True, "command": cmd_to_send})

        if parsed.path == "/api/nodes/command":
            aid = str(data.get("id", ""))
            ctype = str(data.get("type", ""))
            if ctype not in ("update", "uninstall"):
                return self.send_json(400, {"error": "invalid command type"})
            with STATE["lock"]:
                ag = AGENTS.get(aid)
                if not ag:
                    return self.send_json(404, {"error": "节点不存在"})
                ag["pending_cmds"].append({"type": ctype})
            append_log(f"[*] 已向 [{ag['name']}] 队列下发 {ctype} 指令")
            return self.send_json(200, {"ok": True})

        if parsed.path == "/api/nodes/update_all":
            now = time.time()
            cnt = 0
            with STATE["lock"]:
                for ag in AGENTS.values():
                    if (now - ag["last_seen"]) <= ONLINE_TTL:
                        ag["pending_cmds"].append({"type": "update"})
                        cnt += 1
            if cnt == 0:
                return self.send_json(400, {"error": "没有在线的 Agent 节点"})
            append_log(f"[*] 已向全部 {cnt} 个在线节点下发一键更新指令")
            return self.send_json(200, {"ok": True, "count": cnt})

        if parsed.path == "/api/master/update":
            try:
                base_raw = "https://raw.githubusercontent.com/chinahch/proxy/main"
                for fname in ("master.py", "agent.py", "scan.py"):
                    req = urllib.request.Request(f"{base_raw}/{fname}", headers={"User-Agent": "ProxyIP-Master"})
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        content = resp.read()
                    dest = DATA_DIR / fname
                    tmp = dest.with_suffix(".py.tmp")
                    tmp.write_bytes(content)
                    os.replace(tmp, dest)
                    os.chmod(dest, 0o755)
            except Exception as e:
                return self.send_json(500, {"error": f"拉取 GitHub 更新失败: {e}"})

            def _restart():
                time.sleep(0.5)
                if shutil.which("systemctl") and os.path.exists("/etc/systemd/system/proxyip-master.service"):
                    subprocess.Popen(["systemctl", "restart", "proxyip-master.service"])

            threading.Thread(target=_restart, daemon=True).start()
            return self.send_json(200, {"ok": True})

        if parsed.path == "/api/nodes/toggle":
            aid = str(data.get("id", ""))
            with STATE["lock"]:
                ag = AGENTS.get(aid)
                if ag:
                    ag["enabled"] = not ag.get("enabled", True)
            return self.send_json(200, {"ok": True})

        if parsed.path == "/api/nodes/delete":
            aid = str(data.get("id", ""))
            with STATE["lock"]:
                AGENTS.pop(aid, None)
                STATE["assigned_ids"].discard(aid)
            return self.send_json(200, {"ok": True})

        if parsed.path == "/api/start":
            targets = str(data.get("targets", "")).strip()
            ports = str(data.get("ports", "1-65535")).strip() or "1-65535"
            rate = int(data.get("rate", 10000))
            conc = int(data.get("concurrency", 150))
            if not targets:
                return self.send_json(400, {"error": "请输入至少一个目标"})

            with STATE["lock"]:
                if STATE["running"]:
                    return self.send_json(409, {"error": "集群扫描任务正在运行"})
                now = time.time()
                ready = [
                    ag for ag in AGENTS.values()
                    if ag.get("enabled", True) and (now - ag["last_seen"]) <= ONLINE_TTL and not ag["running"]
                ]
                if not ready:
                    return self.send_json(400, {"error": "没有在线且空闲的 Agent 节点"})

                assignments = plan_assignments(targets, ports, ready)
                if not assignments:
                    return self.send_json(400, {"error": "未解析到有效目标"})

                task_id = uuid.uuid4().hex[:10]
                batch_name = sanitize_batch_name(str(data.get("name", "")))
                STATE["running"] = True
                STATE["task_id"] = task_id
                STATE["task_name"] = batch_name
                STATE["saved_path"] = str(RESULTS_DIR / f"{batch_name}.txt")
                STATE["started_at"] = time.time()
                STATE["stop_flag"] = False
                STATE["progress"] = 2
                STATE["stage"] = f"已下发任务至 {len(assignments)} 个 Agent..."
                STATE["logs"] = [f"[*] 开始集群调度 (task={task_id}, 备注={batch_name})：共 {len(assignments)} 个在线空闲 Agent 参与，结果将保存至 {STATE['saved_path']}"]
                STATE["log_offset"] = 0
                STATE["results"] = []
                STATE["assigned_ids"] = {ag["id"] for ag, _, _ in assignments}

                for ag, n_targets, n_ports in assignments:
                    ag["pending_cmds"].append({
                        "type": "start",
                        "task_id": task_id,
                        "targets": n_targets,
                        "ports": n_ports,
                        "rate": rate,
                        "concurrency": conc,
                    })
                    cnt = len(n_targets.splitlines())
                    STATE["logs"].append(f"[*] 排队派发至 [{ag['name']}]: {cnt} 行目标, 端口 {n_ports}")

            return self.send_json(200, {"ok": True, "dispatched": len(assignments)})

        if parsed.path == "/api/stop":
            with STATE["lock"]:
                STATE["stop_flag"] = True
                for ag in AGENTS.values():
                    ag["pending_cmds"] = [c for c in ag["pending_cmds"] if c.get("type") != "start"]
                    if ag["running"]:
                        ag["pending_cmds"].append({"type": "stop", "task_id": ag.get("task_id", "")})
            append_log("[!] 已向所有运行中的 Agent 发送停止指令")
            return self.send_json(200, {"ok": True})

        self.send_json(404, {"error": "not found"})


if __name__ == "__main__":
    print(f"[*] ProxyIP Agent 集群主控启动在 0.0.0.0:{MASTER_PORT} (Token: {CLUSTER_TOKEN})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", MASTER_PORT), Handler).serve_forever()
