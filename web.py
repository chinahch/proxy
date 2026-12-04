#!/usr/bin/env python3
import json
import os
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATE = {
    "running": False,
    "logs": [],
    "proc": None,
    "lock": threading.Lock(),
    "out_file": "/opt/proxyip-scanner/results/latest_valid.txt",
}

HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxyIP 全端口批量扫描器 (1-65535)</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}
  .wrap{max-width:980px;margin:0 auto}
  h1{font-size:22px;margin:0 0 16px;color:#38bdf8}
  .card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:18px;margin-bottom:16px}
  label{display:block;font-size:13px;color:#94a3b8;margin-bottom:6px}
  textarea,input{width:100%;box-sizing:border-box;background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:8px;padding:10px;font-family:monospace;font-size:13px}
  textarea{min-height:110px;resize:vertical}
  .row{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;margin-top:12px}
  .btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}
  button{border:0;border-radius:8px;padding:10px 16px;font-weight:600;cursor:pointer;font-size:14px}
  .primary{background:#0284c7;color:#fff}.primary:disabled{opacity:.5;cursor:not-allowed}
  .danger{background:#dc2626;color:#fff}
  .ghost{background:#334155;color:#e2e8f0}
  pre{background:#020617;border:1px solid #1e293b;border-radius:8px;padding:12px;max-height:240px;overflow:auto;font-size:12px;line-height:1.45;margin:0;white-space:pre-wrap}
  table{width:100%;border-collapse:collapse;font-size:13px;font-family:monospace}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #334155}
  th{color:#94a3b8}
  .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;background:#0369a1;color:#e0f2fe}
</style>
</head>
<body>
<div class="wrap">
  <h1>ProxyIP 全端口批量扫描器 <span class="badge">masscan + CheckProxyIP</span></h1>
  <div class="card">
    <label>目标列表（每行一个：单 IP、多 IP、CIDR 段如 1.2.3.0/24，或 IP:Port）</label>
    <textarea id="targets" placeholder="例如:&#10;8.223.63.150&#10;104.21.0.0/24"></textarea>
    <div class="row">
      <div><label>端口范围（默认 1-65535）</label><input id="ports" value="1-65535"></div>
      <div><label>masscan 速率 (pps)</label><input id="rate" type="number" value="10000"></div>
      <div><label>TLS/HTTP 验证并发</label><input id="conc" type="number" value="150"></div>
    </div>
    <div class="btns">
      <button id="startBtn" class="primary" onclick="startScan()">开始扫描</button>
      <button id="stopBtn" class="danger" onclick="stopScan()">停止扫描</button>
      <button class="ghost" onclick="copyValid()">复制全部有效 IP:Port</button>
      <span id="statusTxt" style="align-self:center;font-size:13px;color:#94a3b8"></span>
    </div>
  </div>
  <div class="card">
    <label>有效 ProxyIP 结果 (<span id="hitCount">0</span>)</label>
    <table><thead><tr><th>IP:Port</th><th>延迟</th><th>出口 IP</th><th>地区 / ASN</th></tr></thead><tbody id="tbody"></tbody></table>
  </div>
  <div class="card">
    <label>实时扫描日志</label>
    <pre id="logs"></pre>
  </div>
</div>
<script>
let lastResults = [];
async function startScan(){
  const res = await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    targets: document.getElementById('targets').value,
    ports: document.getElementById('ports').value,
    rate: Number(document.getElementById('rate').value)||10000,
    concurrency: Number(document.getElementById('conc').value)||150
  })});
  const d = await res.json();
  if(!res.ok) alert(d.error||'启动失败');
  poll();
}
async function stopScan(){ await fetch('/api/stop',{method:'POST'}); poll(); }
function copyValid(){
  if(!lastResults.length) return alert('暂无有效结果');
  navigator.clipboard.writeText(lastResults.map(x=>x.target).join('\n'));
  alert('已复制 '+lastResults.length+' 条结果');
}
async function poll(){
  try{
    const res = await fetch('/api/status');
    const d = await res.json();
    document.getElementById('startBtn').disabled = d.running;
    document.getElementById('statusTxt').textContent = d.running ? '扫描运行中...' : '空闲';
    document.getElementById('logs').textContent = d.logs.join('\n');
    const logEl = document.getElementById('logs');
    logEl.scrollTop = logEl.scrollHeight;
    lastResults = d.results || [];
    document.getElementById('hitCount').textContent = lastResults.length;
    document.getElementById('tbody').innerHTML = lastResults.map(r=>
      `<tr><td>${r.target}</td><td>${r.latency_ms} ms</td><td>${r.exit_ip}</td><td>${r.colo||''} ${r.asn||''}</td></tr>`
    ).join('');
  }catch(e){}
}
setInterval(poll, 1500);
poll();
</script>
</body>
</html>"""


def run_job(targets_text: str, ports: str, rate: int, concurrency: int):
    tf = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
    tf.write(targets_text)
    tf.close()
    try:
        cmd = [
            "python3", "/opt/proxyip-scanner/scan.py",
            "-f", tf.name,
            "-p", ports or "1-65535",
            "-r", str(max(100, min(rate, 100000))),
            "-c", str(max(10, min(concurrency, 500))),
            "-o", STATE["out_file"],
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        with STATE["lock"]:
            STATE["proc"] = proc
        for line in proc.stdout:
            with STATE["lock"]:
                STATE["logs"].append(line.rstrip("\n"))
                if len(STATE["logs"]) > 300:
                    STATE["logs"] = STATE["logs"][-300:]
        proc.wait()
    finally:
        if os.path.exists(tf.name):
            os.remove(tf.name)
        with STATE["lock"]:
            STATE["running"] = False
            STATE["proc"] = None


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
        if self.path == "/":
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/status":
            results = []
            detail = Path(STATE["out_file"]).with_suffix(".json")
            if detail.exists():
                try:
                    results = json.loads(detail.read_text(encoding="utf-8"))
                except Exception:
                    results = []
            with STATE["lock"]:
                self.send_json(200, {"running": STATE["running"], "logs": list(STATE["logs"]), "results": results})
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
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
                    STATE["logs"].append("[!] 用户手动停止扫描")
            return self.send_json(200, {"ok": True})
        self.send_json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8899), Handler).serve_forever()
