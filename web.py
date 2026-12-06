#!/usr/bin/env python3
import json
import os
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

STATE = {
    "running": False,
    "logs": [],
    "log_offset": 0,
    "progress": 0,
    "stage": "空闲",
    "targets": "",
    "ports": "1-65535",
    "rate": 10000,
    "concurrency": 150,
    "proc": None,
    "lock": threading.Lock(),
    "out_file": "/opt/proxyip-scanner/results/latest_valid.txt",
}

AUTH_TOKEN = os.environ.get("PROXYIP_TOKEN", "").strip()

HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxyIP 全端口批量扫描器 (1-65535)</title>
<style>
  :root{--bg:#0b1120;--card:#131c31;--bd:#24324d;--tx:#e2e8f0;--mut:#94a3b8;--pri:#0ea5e9;--pri-h:#0284c7}
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--tx);margin:0;padding:24px}
  .wrap{max-width:1000px;margin:0 auto}
  h1{font-size:21px;margin:0 0 16px;color:#38bdf8;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .badge{padding:3px 10px;border-radius:999px;font-size:12px;background:#0c4a6e;color:#7dd3fc;font-weight:500}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:16px}
  label{display:flex;justify-content:space-between;align-items:center;font-size:13px;color:var(--mut);margin-bottom:8px}
  textarea,input{width:100%;background:#090e1a;color:#f8fafc;border:1px solid var(--bd);border-radius:8px;padding:10px 12px;font-family:ui-monospace,Consolas,monospace;font-size:13px;outline:none;transition:border-color .15s}
  textarea:focus,input:focus{border-color:var(--pri)}
  textarea{min-height:108px;resize:vertical}
  .row{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:12px;margin-top:12px}
  @media(max-width:720px){.row{grid-template-columns:1fr}}
  .chips{display:flex;gap:6px;flex-wrap:wrap}
  .chip{background:#1e293b;color:#cbd5e1;border:1px solid #334155;border-radius:6px;padding:3px 8px;font-size:11px;cursor:pointer}
  .chip:hover{border-color:var(--pri);color:#fff}
  .btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap;align-items:center}
  button{border:0;border-radius:8px;padding:9px 16px;font-weight:600;cursor:pointer;font-size:13px;transition:transform .08s,opacity .15s}
  button:active{transform:scale(.97)}
  .primary{background:var(--pri);color:#fff}.primary:hover{background:var(--pri-h)}.primary:disabled{opacity:.45;cursor:not-allowed}
  .danger{background:#dc2626;color:#fff}.danger:hover{background:#b91c1c}.danger:disabled{opacity:.45;cursor:not-allowed}
  .ghost{background:#1e293b;color:#e2e8f0;border:1px solid #334155}.ghost:hover{background:#293548}
  .prog-wrap{margin-top:14px;background:#090e1a;border:1px solid var(--bd);border-radius:999px;height:10px;overflow:hidden}
  .prog-bar{height:100%;width:0%;background:linear-gradient(90deg,#0284c7,#38bdf8);transition:width .25s ease}
  .prog-meta{display:flex;justify-content:space-between;font-size:12px;color:var(--mut);margin-top:6px}
  pre{background:#090e1a;border:1px solid var(--bd);border-radius:8px;padding:12px;height:220px;overflow:auto;font-size:12px;line-height:1.5;margin:0;white-space:pre-wrap;font-family:ui-monospace,Consolas,monospace}
  table{width:100%;border-collapse:collapse;font-size:13px;font-family:ui-monospace,Consolas,monospace}
  th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--bd)}
  th{color:var(--mut);font-weight:600}
  tbody tr{cursor:pointer;transition:background .1s}
  tbody tr:hover{background:#1a2742}
  .toast{position:fixed;right:20px;bottom:20px;background:#0284c7;color:#fff;padding:10px 16px;border-radius:8px;font-size:13px;font-weight:500;opacity:0;transform:translateY(8px);transition:all .2s;pointer-events:none;z-index:99}
  .toast.show{opacity:1;transform:translateY(0)}
</style>
</head>
<body>
<div class="wrap">
  <h1>ProxyIP 全端口批量扫描器 <span class="badge">masscan + CheckProxyIP</span></h1>

  <div class="card">
    <label>
      <span>目标列表（单 IP / 多 IP / CIDR / IP:Port，Ctrl+Enter 快速开始）</span>
      <span class="chips">
        <span class="chip" onclick="setPorts('1-65535')">全端口 1-65535</span>
        <span class="chip" onclick="setPorts('443,2053,2083,2087,2096,8443')">CF 常用 TLS 端口</span>
        <span class="chip" onclick="clearAll()">清空</span>
      </span>
    </label>
    <textarea id="targets" placeholder="例如:&#10;101.201.180.210&#10;104.21.0.0/24"></textarea>
    <div class="row">
      <div><label>端口范围</label><input id="ports" value="1-65535"></div>
      <div><label>masscan 速率 (pps)</label><input id="rate" type="number" value="10000"></div>
      <div><label>TLS/HTTP 验证并发</label><input id="conc" type="number" value="150"></div>
    </div>
    <div class="btns">
      <button id="startBtn" class="primary" onclick="startScan()">开始扫描</button>
      <button id="stopBtn" class="danger" onclick="stopScan()" disabled>停止扫描</button>
      <button class="ghost" onclick="copyValid()">复制全部有效 IP:Port</button>
    </div>
    <div class="prog-wrap"><div id="progBar" class="prog-bar"></div></div>
    <div class="prog-meta"><span id="stageTxt">空闲</span><span id="pctTxt">0%</span></div>
  </div>

  <div class="card">
    <label><span>有效 ProxyIP 结果 (<b id="hitCount">0</b>)</span><span style="font-size:12px">点击任意行可复制 IP:Port</span></label>
    <table>
      <thead><tr><th>IP:Port</th><th>延迟</th><th>出口 IP</th><th>地区 / ASN</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>

  <div class="card">
    <label><span>实时扫描日志</span><span class="chip" onclick="document.getElementById('logs').textContent=''">清屏</span></label>
    <pre id="logs"></pre>
  </div>
</div>
<div id="toast" class="toast"></div>

<script>
let lastResults = [];
let lastResultsSig = '';
let logCursor = 0;
let timer = null;
let hydrated = false;

(function restoreLocal(){
  try{
    const t = localStorage.getItem('pip_targets');
    const p = localStorage.getItem('pip_ports');
    const r = localStorage.getItem('pip_rate');
    const c = localStorage.getItem('pip_conc');
    if(t) document.getElementById('targets').value = t;
    if(p) document.getElementById('ports').value = p;
    if(r) document.getElementById('rate').value = r;
    if(c) document.getElementById('conc').value = c;
  }catch(e){}
})();

function toast(msg){
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(()=>el.classList.remove('show'), 1800);
}

function setPorts(v){ document.getElementById('ports').value = v; toast('端口已切换为 ' + v); }
function clearAll(){ document.getElementById('targets').value = ''; }

document.getElementById('targets').addEventListener('keydown', e=>{
  if((e.ctrlKey || e.metaKey) && e.key === 'Enter') startScan();
});

async function startScan(){
  const targets = document.getElementById('targets').value.trim();
  if(!targets) return toast('请先输入目标 IP 或 CIDR');
  const ports = document.getElementById('ports').value.trim() || '1-65535';
  const rate = Number(document.getElementById('rate').value)||10000;
  const conc = Number(document.getElementById('conc').value)||150;
  try{
    localStorage.setItem('pip_targets', targets);
    localStorage.setItem('pip_ports', ports);
    localStorage.setItem('pip_rate', String(rate));
    localStorage.setItem('pip_conc', String(conc));
  }catch(e){}
  document.getElementById('logs').textContent = '';
  logCursor = 0;
  lastResultsSig = '';
  const res = await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    targets, ports, rate, concurrency: conc
  })});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '启动失败');
  toast('扫描已启动');
  schedulePoll(250);
}

async function stopScan(){
  await fetch('/api/stop',{method:'POST'});
  toast('已发送停止信号');
  schedulePoll(200);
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

function schedulePoll(ms){
  clearTimeout(timer);
  timer = setTimeout(poll, ms);
}

async function poll(){
  let nextMs = 1500;
  try{
    const res = await fetch('/api/status?since=' + logCursor);
    const d = await res.json();
    document.getElementById('startBtn').disabled = d.running;
    document.getElementById('stopBtn').disabled = !d.running;
    document.getElementById('progBar').style.width = (d.progress || 0) + '%';
    document.getElementById('pctTxt').textContent = (d.progress || 0) + '%';
    document.getElementById('stageTxt').textContent = d.stage || (d.running ? '运行中' : '空闲');
    if(!hydrated){
      hydrated = true;
      if(d.targets && !document.getElementById('targets').value) document.getElementById('targets').value = d.targets;
      if(d.ports) document.getElementById('ports').value = d.ports;
      if(d.rate) document.getElementById('rate').value = d.rate;
      if(d.concurrency) document.getElementById('conc').value = d.concurrency;
    }
    nextMs = d.running ? 450 : 2500;

    if(d.logs && d.logs.length){
      const logEl = document.getElementById('logs');
      const atBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 36;
      logEl.textContent += (logEl.textContent ? '\n' : '') + d.logs.join('\n');
      logCursor = d.next_since;
      if(atBottom) logEl.scrollTop = logEl.scrollHeight;
    }

    const results = d.results || [];
    const sig = results.map(r=>r.target+':'+r.latency_ms).join('|');
    if(sig !== lastResultsSig){
      lastResultsSig = sig;
      lastResults = results;
      document.getElementById('hitCount').textContent = results.length;
      document.getElementById('tbody').innerHTML = results.map(r=>
        `<tr onclick="copyText('${r.target}','已复制 ${r.target}')"><td>${r.target}</td><td>${r.latency_ms} ms</td><td>${r.exit_ip}</td><td>${r.colo||''} ${r.asn||''}</td></tr>`
      ).join('');
    }
  }catch(e){}
  schedulePoll(nextMs);
}
poll();
</script>
</body>
</html>"""


def append_log(line: str):
    with STATE["lock"]:
        if line.startswith("PROGRESS:"):
            parts = line.split(":", 3)
            if len(parts) == 4:
                stage_num, pct_str, msg = parts[1], parts[2], parts[3]
                try:
                    pct = int(pct_str)
                except ValueError:
                    pct = 0
                if stage_num == "1":
                    STATE["progress"] = int(pct * 0.5)
                    STATE["stage"] = msg
                else:
                    STATE["progress"] = 50 + int(pct * 0.5)
                    STATE["stage"] = msg
                return
        if line.startswith("[✓]"):
            STATE["progress"] = 100
            STATE["stage"] = line.replace("[✓] ", "")
        STATE["logs"].append(line)
        if len(STATE["logs"]) > 500:
            drop = len(STATE["logs"]) - 500
            STATE["logs"] = STATE["logs"][drop:]
            STATE["log_offset"] += drop


def run_job(targets_text: str, ports: str, rate: int, concurrency: int):
    tf = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
    tf.write(targets_text)
    tf.close()
    try:
        cmd = [
            "python3", "-u", "/opt/proxyip-scanner/scan.py",
            "-f", tf.name,
            "-p", ports or "1-65535",
            "-r", str(max(100, min(rate, 100000))),
            "-c", str(max(10, min(concurrency, 500))),
            "-o", STATE["out_file"],
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        with STATE["lock"]:
            STATE["proc"] = proc
        for line in proc.stdout:
            append_log(line.rstrip("\n"))
        proc.wait()
    finally:
        if os.path.exists(tf.name):
            os.remove(tf.name)
        with STATE["lock"]:
            STATE["running"] = False
            STATE["proc"] = None
            if STATE["progress"] < 100 and "停止" not in STATE["stage"]:
                STATE["progress"] = 100
                STATE["stage"] = "扫描完成"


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

    def check_auth(self, parsed_query=""):
        if not AUTH_TOKEN:
            return True
        hdr = self.headers.get("X-Token", "").strip()
        if hdr == AUTH_TOKEN:
            return True
        if parsed_query:
            qs = parse_qs(parsed_query)
            if qs.get("token", [""])[0].strip() == AUTH_TOKEN:
                return True
        self.send_json(401, {"error": "unauthorized"})
        return False

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/status":
            if not self.check_auth(parsed.query):
                return
            qs = parse_qs(parsed.query)
            try:
                since = max(0, int(qs.get("since", ["0"])[0]))
            except ValueError:
                since = 0

            results = []
            detail = Path(STATE["out_file"]).with_suffix(".json")
            if detail.exists():
                try:
                    results = json.loads(detail.read_text(encoding="utf-8"))
                except Exception:
                    results = []

            with STATE["lock"]:
                base = STATE["log_offset"]
                total_len = base + len(STATE["logs"])
                rel = max(0, since - base)
                delta = STATE["logs"][rel:] if rel < len(STATE["logs"]) else []
                self.send_json(200, {
                    "running": STATE["running"],
                    "progress": STATE["progress"],
                    "stage": STATE["stage"],
                    "targets": STATE["targets"],
                    "ports": STATE["ports"],
                    "rate": STATE["rate"],
                    "concurrency": STATE["concurrency"],
                    "logs": delta,
                    "next_since": total_len,
                    "results": results,
                })
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if not self.check_auth(parsed.query):
            return
        ln = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(ln) if ln else b"{}"
        if self.path == "/api/start":
            data = json.loads(raw.decode("utf-8"))
            targets = str(data.get("targets", "")).strip()
            if not targets:
                return self.send_json(400, {"error": "请输入至少一个目标 IP 或 CIDR"})
            with STATE["lock"]:
                if STATE["running"]:
                    return self.send_json(409, {"error": "已有扫描任务正在运行"})
                STATE["running"] = True
                STATE["logs"] = ["[*] 正在启动扫描任务..."]
                STATE["log_offset"] = 0
                STATE["progress"] = 2
                STATE["stage"] = "准备扫描..."
                STATE["targets"] = targets
                STATE["ports"] = str(data.get("ports", "1-65535"))
                STATE["rate"] = int(data.get("rate", 10000))
                STATE["concurrency"] = int(data.get("concurrency", 150))
                detail = Path(STATE["out_file"]).with_suffix(".json")
                if detail.exists():
                    detail.unlink()
            t = threading.Thread(
                target=run_job,
                args=(targets, str(data.get("ports", "1-65535")), int(data.get("rate", 10000)), int(data.get("concurrency", 150))),
                daemon=True,
            )
            t.start()
            return self.send_json(200, {"ok": True})
        elif self.path == "/api/stop":
            with STATE["lock"]:
                if STATE["proc"]:
                    STATE["proc"].terminate()
                    STATE["stage"] = "已停止"
                    STATE["logs"].append("[!] 用户手动停止扫描")
            return self.send_json(200, {"ok": True})
        self.send_json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8899), Handler).serve_forever()
