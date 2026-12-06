#!/usr/bin/env python3
import concurrent.futures
import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DEFAULT_DIR = Path("/opt/proxyip-scanner")
NODES_FILE = Path(
    os.environ.get(
        "PROXYIP_NODES_FILE",
        str(DEFAULT_DIR / "nodes.json") if DEFAULT_DIR.exists() else str(Path(__file__).with_name("nodes.json")),
    )
)
MASTER_PORT = int(os.environ.get("PROXYIP_MASTER_PORT", "8900"))

STATE = {
    "running": False,
    "progress": 0,
    "stage": "空闲",
    "targets": "",
    "ports": "1-65535",
    "rate": 10000,
    "concurrency": 150,
    "logs": [],
    "log_offset": 0,
    "results": [],
    "active_nodes": {},  # node_id -> {"node": dict, "cursor": int, "progress": int, "stage": str, "running": bool, "hits": int, "error": str}
    "stop_flag": False,
    "lock": threading.Lock(),
}


def load_nodes():
    if NODES_FILE.exists():
        try:
            data = json.loads(NODES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
        except Exception:
            pass
    return []


def save_nodes(nodes):
    NODES_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = NODES_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(nodes, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, NODES_FILE)


def append_log(line: str):
    with STATE["lock"]:
        STATE["logs"].append(line)
        if len(STATE["logs"]) > 800:
            drop = len(STATE["logs"]) - 800
            STATE["logs"] = STATE["logs"][drop:]
            STATE["log_offset"] += drop


def normalize_url(url: str) -> str:
    u = url.strip().rstrip("/")
    if u and not u.startswith(("http://", "https://")):
        u = "http://" + u
    return u


def node_request(node: dict, path: str, method: str = "GET", payload=None, timeout: float = 4.0):
    url = normalize_url(node["url"]) + path
    headers = {}
    token = str(node.get("token") or "").strip()
    if token:
        headers["X-Token"] = token
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return True, resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            err_obj = json.loads(raw)
        except Exception:
            err_obj = {"error": raw or str(e)}
        return False, e.code, err_obj
    except Exception as e:
        return False, 0, {"error": str(e)}


def probe_node(node: dict) -> dict:
    if not node.get("enabled", True):
        return {**node, "online": False, "busy": False, "status_text": "已禁用", "progress": 0, "stage": "已禁用", "hits": 0}
    ok, code, data = node_request(node, "/api/status?since=999999999", timeout=3.0)
    if not ok:
        msg = "认证失败(401)" if code == 401 else f"离线 ({data.get('error', code)})"
        return {**node, "online": False, "busy": False, "status_text": msg, "progress": 0, "stage": msg, "hits": 0}
    busy = bool(data.get("running", False))
    prog = int(data.get("progress", 0))
    stage = str(data.get("stage", "空闲"))
    hits = len(data.get("results") or [])
    return {
        **node,
        "online": True,
        "busy": busy,
        "status_text": "扫描中" if busy else "在线空闲",
        "progress": prog,
        "stage": stage,
        "hits": hits,
    }


def parse_target_lines(text: str):
    items = []
    for raw in text.splitlines():
        s = raw.strip().split("#")[0].strip()
        if s:
            items.append(s)
    return list(dict.fromkeys(items))


def split_cidrs_for_workers(items: list, worker_count: int) -> list:
    """If there are fewer target items than workers, split CIDR networks so work spreads evenly."""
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
    """Split a port range/list into worker_count chunks if possible."""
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
    # Comma-separated explicit ports
    parts = [p.strip() for p in s.split(",") if p.strip()]
    if len(parts) >= worker_count:
        buckets = [[] for _ in range(worker_count)]
        for idx, p in enumerate(parts):
            buckets[idx % worker_count].append(p)
        return [",".join(b) for b in buckets if b]
    return [s]


def plan_assignments(targets_text: str, ports_str: str, online_nodes: list):
    """Return list of (node, node_targets_text, node_ports_str)."""
    raw_items = parse_target_lines(targets_text)
    if not raw_items or not online_nodes:
        return []
    n = len(online_nodes)
    items = split_cidrs_for_workers(raw_items, n)

    if len(items) >= n:
        buckets = [[] for _ in range(n)]
        for idx, item in enumerate(items):
            buckets[idx % n].append(item)
        return [(online_nodes[i], "\n".join(buckets[i]), ports_str) for i in range(n) if buckets[i]]

    # Fewer targets than workers: try splitting ports across all workers
    port_chunks = split_ports_for_workers(ports_str, n)
    if len(port_chunks) > 1:
        all_targets = "\n".join(items)
        return [(online_nodes[i], all_targets, port_chunks[i]) for i in range(len(port_chunks))]

    # Otherwise use as many workers as targets
    return [(online_nodes[i], items[i], ports_str) for i in range(len(items))]


def aggregator_loop():
    while True:
        with STATE["lock"]:
            if not STATE["running"]:
                return
            active_items = list(STATE["active_nodes"].items())

        def poll_one(nid, info):
            node = info["node"]
            ok, code, data = node_request(node, f"/api/status?since={info['cursor']}", timeout=4.0)
            return nid, ok, code, data

        all_results_map = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(1, len(active_items)))) as ex:
            futs = [ex.submit(poll_one, nid, info) for nid, info in active_items]
            for fut in concurrent.futures.as_completed(futs):
                nid, ok, code, data = fut.result()
                with STATE["lock"]:
                    info = STATE["active_nodes"].get(nid)
                    if not info:
                        continue
                    node_name = info["node"]["name"]
                    if not ok:
                        info["error"] = str(data.get("error", code))
                        info["running"] = False
                        info["stage"] = f"连接异常: {info['error']}"
                        continue
                    info["error"] = ""
                    info["running"] = bool(data.get("running", False))
                    info["progress"] = int(data.get("progress", 0))
                    info["stage"] = str(data.get("stage", ""))
                    info["cursor"] = int(data.get("next_since", info["cursor"]))
                    new_logs = data.get("logs") or []
                    node_res = data.get("results") or []
                    info["hits"] = len(node_res)
                    for item in node_res:
                        t = item.get("target")
                        if not t:
                            continue
                        prev = all_results_map.get(t)
                        if prev is None or item.get("latency_ms", 999999) < prev.get("latency_ms", 999999):
                            all_results_map[t] = {**item, "node": node_name}
                for line in new_logs:
                    append_log(f"[{node_name}] {line}")

        with STATE["lock"]:
            infos = list(STATE["active_nodes"].values())
            still_running = any(i["running"] for i in infos)
            avg_prog = int(sum(i["progress"] for i in infos) / max(1, len(infos)))
            merged = sorted(all_results_map.values(), key=lambda x: x.get("latency_ms", 999999))
            if merged or not still_running:
                # Preserve previous results if a transient poll failed while running
                if merged:
                    STATE["results"] = merged
            STATE["progress"] = 100 if (not still_running and not STATE["stop_flag"]) else avg_prog
            active_cnt = sum(1 for i in infos if i["running"])
            if still_running:
                STATE["stage"] = f"集群扫描中：{active_cnt}/{len(infos)} 节点运行中 · 已汇总命中 {len(STATE['results'])} 个"
            else:
                STATE["running"] = False
                if STATE["stop_flag"]:
                    STATE["stage"] = "已停止"
                else:
                    STATE["progress"] = 100
                    STATE["stage"] = f"集群扫描完成 · 共命中 {len(STATE['results'])} 个有效 ProxyIP"
                return
        time.sleep(1.0)


HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxyIP 分布式集群扫描面板</title>
<style>
  :root{--bg:#0b1120;--card:#131c31;--bd:#24324d;--tx:#e2e8f0;--mut:#94a3b8;--pri:#0ea5e9;--pri-h:#0284c7;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444}
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--tx);margin:0;padding:24px}
  .wrap{max-width:1120px;margin:0 auto}
  h1{font-size:21px;margin:0 0 16px;color:#38bdf8;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .badge{padding:3px 10px;border-radius:999px;font-size:12px;background:#0c4a6e;color:#7dd3fc;font-weight:500}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:16px}
  label{display:flex;justify-content:space-between;align-items:center;font-size:13px;color:var(--mut);margin-bottom:8px;gap:8px;flex-wrap:wrap}
  textarea,input{width:100%;background:#090e1a;color:#f8fafc;border:1px solid var(--bd);border-radius:8px;padding:9px 12px;font-family:ui-monospace,Consolas,monospace;font-size:13px;outline:none;transition:border-color .15s}
  textarea:focus,input:focus{border-color:var(--pri)}
  textarea{min-height:104px;resize:vertical}
  .row{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:12px;margin-top:12px}
  .node-form{display:grid;grid-template-columns:1fr 1.6fr 1fr auto;gap:10px;align-items:end;margin-top:12px}
  @media(max-width:800px){.row,.node-form{grid-template-columns:1fr}}
  .chips{display:flex;gap:6px;flex-wrap:wrap}
  .chip{background:#1e293b;color:#cbd5e1;border:1px solid #334155;border-radius:6px;padding:3px 8px;font-size:11px;cursor:pointer}
  .chip:hover{border-color:var(--pri);color:#fff}
  .btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap;align-items:center}
  button{border:0;border-radius:8px;padding:9px 15px;font-weight:600;cursor:pointer;font-size:13px;transition:transform .08s,opacity .15s}
  button:active{transform:scale(.97)}
  .primary{background:var(--pri);color:#fff}.primary:hover{background:var(--pri-h)}.primary:disabled{opacity:.45;cursor:not-allowed}
  .danger{background:#dc2626;color:#fff}.danger:hover{background:#b91c1c}.danger:disabled{opacity:.45;cursor:not-allowed}
  .ghost{background:#1e293b;color:#e2e8f0;border:1px solid #334155}.ghost:hover{background:#293548}
  .sm{padding:5px 10px;font-size:12px}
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
  .mini-prog{width:80px;height:6px;background:#090e1a;border:1px solid var(--bd);border-radius:999px;overflow:hidden;display:inline-block;vertical-align:middle;margin-right:6px}
  .mini-bar{height:100%;background:var(--pri)}
  .toast{position:fixed;right:20px;bottom:20px;background:#0284c7;color:#fff;padding:10px 16px;border-radius:8px;font-size:13px;font-weight:500;opacity:0;transform:translateY(8px);transition:all .2s;pointer-events:none;z-index:99}
  .toast.show{opacity:1;transform:translateY(0)}
</style>
</head>
<body>
<div class="wrap">
  <h1>ProxyIP 分布式集群扫描面板 <span class="badge">Master 多机调度中心</span></h1>

  <div class="card">
    <label>
      <span>检测节点服务器 (<b id="onlineCount">0</b>/<b id="totalNodes">0</b> 在线) — 任务会自动按节点数平摊拆分</span>
      <span class="chips">
        <span class="chip" onclick="copyJoinCmd()">复制新服务器一键对接命令</span>
        <span class="chip" onclick="refreshNodes()">刷新节点状态</span>
      </span>
    </label>
    <table>
      <thead><tr><th>节点名称</th><th>节点地址</th><th>状态</th><th>进度 / 阶段</th><th>命中</th><th>操作</th></tr></thead>
      <tbody id="nodeBody"></tbody>
    </table>
    <div class="node-form">
      <div><label style="margin-bottom:4px">节点名称</label><input id="nName" placeholder="例如: 香港节点1"></div>
      <div><label style="margin-bottom:4px">节点地址 (Worker URL)</label><input id="nUrl" placeholder="例如: http://154.31.157.33:8899"></div>
      <div><label style="margin-bottom:4px">Token (可选)</label><input id="nToken" placeholder="未设置留空即可"></div>
      <button class="primary" onclick="addNode()">添加节点</button>
    </div>
  </div>

  <div class="card">
    <label>
      <span>目标列表（单 IP / 多 IP / CIDR / IP:Port，自动平摊给在线节点，Ctrl+Enter 快速开始）</span>
      <span class="chips">
        <span class="chip" onclick="setPorts('1-65535')">全端口 1-65535</span>
        <span class="chip" onclick="setPorts('443,2053,2083,2087,2096,8443')">CF 常用 TLS 端口</span>
        <span class="chip" onclick="document.getElementById('targets').value=''">清空</span>
      </span>
    </label>
    <textarea id="targets" placeholder="例如:&#10;104.21.0.0/22&#10;2606:4700:4407:4cf6:3e2a:23ed:2832:1bec:443"></textarea>
    <div class="row">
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
    <label><span>集群汇总有效 ProxyIP (<b id="hitCount">0</b>) — 已自动去重并按延迟排序</span><span style="font-size:12px">点击任意行可复制 IP:Port</span></label>
    <table>
      <thead><tr><th>IP:Port</th><th>延迟</th><th>出口 IP</th><th>地区 / ASN</th><th>来源节点</th></tr></thead>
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
let lastResults = [];
let lastResultsSig = '';
let logCursor = 0;
let timer = null;

function toast(msg){
  const el = document.getElementById('toast');
  el.textContent = msg; el.classList.add('show');
  clearTimeout(toast._t); toast._t = setTimeout(()=>el.classList.remove('show'), 1800);
}
function setPorts(v){ document.getElementById('ports').value = v; toast('端口已切换为 ' + v); }
function copyJoinCmd(){
  const cmd = `curl -sSL ${location.origin}/join.sh | bash`;
  copyText(cmd, '已复制一键对接命令，在新服务器 root 下粘贴运行即可');
}
function esc(s){ return String(s||'').replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
document.getElementById('targets').addEventListener('keydown', e=>{
  if((e.ctrlKey || e.metaKey) && e.key === 'Enter') startCluster();
});

function renderNodes(nodes){
  const nb = document.getElementById('nodeBody');
  document.getElementById('totalNodes').textContent = nodes.length;
  document.getElementById('onlineCount').textContent = nodes.filter(n=>n.online).length;
  if(!nodes.length){
    nb.innerHTML = '<tr><td colspan="6" style="color:var(--mut);text-align:center">暂无节点，请在下方添加 Worker 服务器（如 http://IP:8899）</td></tr>';
    return;
  }
  nb.innerHTML = nodes.map(n=>{
    const dot = !n.online ? 'dot-off' : (n.busy ? 'dot-busy' : 'dot-ok');
    return `<tr>
      <td>${esc(n.name)}</td>
      <td>${esc(n.url)}</td>
      <td><span class="dot ${dot}"></span>${esc(n.status_text)}</td>
      <td><span class="mini-prog"><span class="mini-bar" style="width:${n.progress||0}%"></span></span>${n.progress||0}% · ${esc(n.stage||'')}</td>
      <td>${n.hits||0}</td>
      <td>
        <button class="ghost sm" onclick="toggleNode('${esc(n.id)}')">${n.enabled===false?'启用':'禁用'}</button>
        <button class="danger sm" onclick="delNode('${esc(n.id)}')">删除</button>
      </td>
    </tr>`;
  }).join('');
}

async function refreshNodes(){
  const res = await fetch('/api/nodes');
  const d = await res.json();
  renderNodes(d.nodes || []);
}

async function addNode(){
  const name = document.getElementById('nName').value.trim();
  const url = document.getElementById('nUrl').value.trim();
  const token = document.getElementById('nToken').value.trim();
  if(!url) return toast('请输入节点地址');
  const res = await fetch('/api/nodes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name: name||url, url, token})});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '添加失败');
  document.getElementById('nName').value = '';
  document.getElementById('nUrl').value = '';
  document.getElementById('nToken').value = '';
  toast('节点已添加');
  refreshNodes();
}

async function toggleNode(id){
  await fetch('/api/nodes/toggle',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
  refreshNodes();
}

async function delNode(id){
  await fetch('/api/nodes/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
  toast('节点已删除');
  refreshNodes();
}

async function startCluster(){
  const targets = document.getElementById('targets').value.trim();
  if(!targets) return toast('请先输入目标 IP 或 CIDR');
  document.getElementById('logs').textContent = '';
  logCursor = 0; lastResultsSig = '';
  const res = await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    targets,
    ports: document.getElementById('ports').value.trim() || '1-65535',
    rate: Number(document.getElementById('rate').value)||10000,
    concurrency: Number(document.getElementById('conc').value)||150
  })});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '启动失败');
  toast('已分发任务到 ' + d.dispatched + ' 台节点');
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
function exportTxt(){
  if(!lastResults.length) return toast('暂无有效结果');
  const blob = new Blob([lastResults.map(x=>x.target).join('\n')], {type:'text/plain'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = 'proxyip_cluster_valid.txt'; a.click();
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
    nextMs = d.running ? 800 : 3000;

    if(d.nodes && d.nodes.length) renderNodes(d.nodes);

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
        tr.onclick = ()=>copyText(r.target, '已复制 ' + r.target);
        tr.innerHTML = `<td><b>${esc(r.target)}</b></td><td>${r.latency_ms} ms</td><td>${esc(r.exit_ip)}</td><td>${esc((r.colo||'') + ' ' + (r.asn||''))}</td><td>${esc(r.node||'')}</td>`;
        tb.appendChild(tr);
      }
    }
  }catch(e){}
  schedulePoll(nextMs);
}

refreshNodes();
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

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/join.sh":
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
REPO_DIR="/opt/proxyip-scanner-src"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git curl masscan python3 >/dev/null

if [ -d "${{REPO_DIR}}/.git" ]; then
  git -C "${{REPO_DIR}}" pull -q origin main
else
  rm -rf "${{REPO_DIR}}"
  git clone -q https://github.com/chinahch/proxy.git "${{REPO_DIR}}"
fi

bash "${{REPO_DIR}}/install.sh"

PUB_IP="$(curl -s4 --max-time 5 ifconfig.me || curl -s4 --max-time 5 api.ipify.org || hostname -I | awk '{{print $1}}')"
PUB_IP="$(echo "$PUB_IP" | tr -d '[:space:]')"
WORKER_URL="http://${{PUB_IP}}:8899"

if [ "${{NODE_NAME}}" = "$(hostname)" ]; then
  NODE_NAME="${{NODE_NAME}}-${{PUB_IP}}"
fi

curl -sS -X POST "${{MASTER_URL}}/api/nodes" \\
  -H "Content-Type: application/json" \\
  -d "{{\\"name\\":\\"${{NODE_NAME}}\\",\\"url\\":\\"${{WORKER_URL}}\\",\\"token\\":\\"\\"}}" >/dev/null

echo ""
echo "[✓] 新节点部署并对接完成！"
echo "    - 节点名称: ${{NODE_NAME}}"
echo "    - 节点地址: ${{WORKER_URL}}"
echo "    - 主控面板: ${{MASTER_URL}}"
"""
            body = script.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/nodes":
            nodes = load_nodes()
            if nodes:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(nodes))) as ex:
                    probed = list(ex.map(probe_node, nodes))
            else:
                probed = []
            return self.send_json(200, {"nodes": probed})
        elif parsed.path == "/api/status":
            qs = parse_qs(parsed.query)
            try:
                since = max(0, int(qs.get("since", ["0"])[0]))
            except ValueError:
                since = 0
            with STATE["lock"]:
                base = STATE["log_offset"]
                total_len = base + len(STATE["logs"])
                rel = max(0, since - base)
                delta = STATE["logs"][rel:] if rel < len(STATE["logs"]) else []
                nodes_view = []
                if STATE["running"] and STATE["active_nodes"]:
                    for info in STATE["active_nodes"].values():
                        n = info["node"]
                        nodes_view.append({
                            **n,
                            "online": not bool(info["error"]),
                            "busy": info["running"],
                            "status_text": "异常" if info["error"] else ("扫描中" if info["running"] else "已完成"),
                            "progress": info["progress"],
                            "stage": info["stage"],
                            "hits": info["hits"],
                        })
                return self.send_json(200, {
                    "running": STATE["running"],
                    "progress": STATE["progress"],
                    "stage": STATE["stage"],
                    "logs": delta,
                    "next_since": total_len,
                    "results": STATE["results"],
                    "nodes": nodes_view,
                })
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(ln) if ln else b"{}"
        data = json.loads(raw.decode("utf-8"))

        if self.path == "/api/nodes":
            url = normalize_url(str(data.get("url", "")))
            if not url:
                return self.send_json(400, {"error": "节点地址不能为空"})
            name = str(data.get("name") or url).strip()
            token = str(data.get("token") or "").strip()
            nodes = load_nodes()
            existing = next((n for n in nodes if normalize_url(n.get("url", "")) == url), None)
            if existing:
                existing["name"] = name
                existing["token"] = token
                existing["enabled"] = True
            else:
                nodes.append({"id": uuid.uuid4().hex[:8], "name": name, "url": url, "token": token, "enabled": True})
            save_nodes(nodes)
            return self.send_json(200, {"ok": True})

        if self.path == "/api/nodes/toggle":
            nid = str(data.get("id", ""))
            nodes = load_nodes()
            for n in nodes:
                if n.get("id") == nid:
                    n["enabled"] = not n.get("enabled", True)
            save_nodes(nodes)
            return self.send_json(200, {"ok": True})

        if self.path == "/api/nodes/delete":
            nid = str(data.get("id", ""))
            nodes = [n for n in load_nodes() if n.get("id") != nid]
            save_nodes(nodes)
            return self.send_json(200, {"ok": True})

        if self.path == "/api/start":
            targets = str(data.get("targets", "")).strip()
            ports = str(data.get("ports", "1-65535")).strip() or "1-65535"
            rate = int(data.get("rate", 10000))
            conc = int(data.get("concurrency", 150))
            if not targets:
                return self.send_json(400, {"error": "请输入至少一个目标"})

            with STATE["lock"]:
                if STATE["running"]:
                    return self.send_json(409, {"error": "集群扫描任务正在运行"})

            nodes = [n for n in load_nodes() if n.get("enabled", True)]
            if not nodes:
                return self.send_json(400, {"error": "没有已启用的节点"})

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(nodes))) as ex:
                probed = list(ex.map(probe_node, nodes))
            ready = [p for p in probed if p["online"] and not p["busy"]]
            if not ready:
                return self.send_json(400, {"error": "没有在线且空闲的节点（请检查节点状态）"})

            assignments = plan_assignments(targets, ports, ready)
            if not assignments:
                return self.send_json(400, {"error": "未解析到有效目标"})

            with STATE["lock"]:
                STATE["running"] = True
                STATE["stop_flag"] = False
                STATE["progress"] = 2
                STATE["stage"] = f"正在向 {len(assignments)} 台节点分发任务..."
                STATE["logs"] = [f"[*] 开始集群调度：共 {len(assignments)} 台在线空闲节点参与扫描"]
                STATE["log_offset"] = 0
                STATE["results"] = []
                STATE["active_nodes"] = {}

            def dispatch_one(item):
                node, n_targets, n_ports = item
                ok, code, resp = node_request(
                    node,
                    "/api/start",
                    method="POST",
                    payload={"targets": n_targets, "ports": n_ports, "rate": rate, "concurrency": conc},
                    timeout=6.0,
                )
                return node, n_targets, n_ports, ok, code, resp

            dispatched = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(assignments))) as ex:
                for node, n_targets, n_ports, ok, code, resp in ex.map(dispatch_one, assignments):
                    cnt = len(n_targets.splitlines())
                    if ok:
                        dispatched += 1
                        with STATE["lock"]:
                            STATE["active_nodes"][node["id"]] = {
                                "node": node,
                                "cursor": 0,
                                "progress": 2,
                                "stage": "已启动",
                                "running": True,
                                "hits": 0,
                                "error": "",
                            }
                        append_log(f"[*] 已派发至 [{node['name']}]: {cnt} 行目标, 端口 {n_ports}")
                    else:
                        append_log(f"[!] 派发至 [{node['name']}] 失败 ({code}): {resp.get('error', resp)}")

            if dispatched == 0:
                with STATE["lock"]:
                    STATE["running"] = False
                    STATE["stage"] = "所有节点派发失败"
                return self.send_json(500, {"error": "所有节点任务派发均失败"})

            threading.Thread(target=aggregator_loop, daemon=True).start()
            return self.send_json(200, {"ok": True, "dispatched": dispatched})

        if self.path == "/api/stop":
            with STATE["lock"]:
                STATE["stop_flag"] = True
                active = [info["node"] for info in STATE["active_nodes"].values() if info["running"]]
            if active:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(active))) as ex:
                    list(ex.map(lambda n: node_request(n, "/api/stop", method="POST", payload={}, timeout=4.0), active))
            append_log("[!] 已向所有运行中的节点发送停止指令")
            return self.send_json(200, {"ok": True})

        self.send_json(404, {"error": "not found"})


if __name__ == "__main__":
    print(f"[*] ProxyIP Master 集群面板启动在 0.0.0.0:{MASTER_PORT} (节点配置: {NODES_FILE})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", MASTER_PORT), Handler).serve_forever()
