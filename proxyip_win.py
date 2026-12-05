#!/usr/bin/env python3
import asyncio
import ipaddress
import json
import os
import re
import ssl
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PROBE_HOST = "ipv4.090227.xyz"
PROBE_REQ = (
    f"GET / HTTP/1.1\r\n"
    f"Host: {PROBE_HOST}\r\n"
    f"Accept: application/json, text/plain, */*\r\n"
    f"Accept-Language: en-US,en;q=0.9\r\n"
    f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    f"(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\n"
    f"Accept-Encoding: identity\r\n"
    f"Connection: close\r\n\r\n"
).encode("utf-8")

SPEED_ENDPOINTS = [
    ("speed.cloudflare.com", "/__down?bytes=50000000", ""),
    ("download.parallels.com", "/desktop/v19/19.4.1-54985/ParallelsDesktop-19.4.1-54985.dmg", "Range: bytes=0-52428799\r\n"),
]

STATE = {
    "running": False,
    "speeding": False,
    "stop_flag": False,
    "progress": 0,
    "stage": "空闲",
    "logs": [],
    "log_offset": 0,
    "results": [],
    "loop": None,
    "active_tasks": set(),
    "lock": threading.Lock(),
}


def fmt_eta(sec: float) -> str:
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def log(msg: str):
    with STATE["lock"]:
        STATE["logs"].append(msg)
        if len(STATE["logs"]) > 500:
            drop = len(STATE["logs"]) - 500
            STATE["logs"] = STATE["logs"][drop:]
            STATE["log_offset"] += drop


def set_progress(pct: int, stage: str):
    with STATE["lock"]:
        STATE["progress"] = max(0, min(100, pct))
        STATE["stage"] = stage


def decode_chunked(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(body):
        line_end = body.find(b"\r\n", pos)
        if line_end < 0:
            break
        size_hex = body[pos:line_end].split(b";", 1)[0].strip()
        if not size_hex:
            break
        size = int(size_hex, 16)
        if size == 0:
            break
        start = line_end + 2
        end = start + size
        out.extend(body[start:end])
        pos = end + 2
    return bytes(out)


def pick_exit_ip(payload: dict) -> str:
    for key in ("ip", "IP", "clientIp", "client_ip", "address", "origin"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def parse_ports(ports_str: str):
    ports = []
    for part in ports_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.strip().isdigit() and b.strip().isdigit():
                lo, hi = int(a.strip()), int(b.strip())
                if 1 <= lo <= hi <= 65535:
                    ports.extend(range(lo, hi + 1))
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535:
                ports.append(p)
    return list(dict.fromkeys(ports))


def format_target(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def expand_targets(text: str):
    ips = []
    direct_pairs = []
    for raw in text.splitlines():
        s = raw.strip().split("#")[0].strip()
        if not s:
            continue
        # [IPv6]:port or [IPv6]
        if s.startswith("["):
            m = re.match(r"^\[([^\]]+)\](?::(\d{1,5}))?$", s)
            if m:
                host, p = m.group(1), m.group(2)
                try:
                    ip_norm = str(ipaddress.ip_address(host))
                    if p and 1 <= int(p) <= 65535:
                        direct_pairs.append((ip_norm, int(p)))
                    else:
                        ips.append(ip_norm)
                    continue
                except ValueError:
                    pass
        # Bare IPv4 / IPv6 / CIDR (check before unbracketed IPv6:port so valid IPv6 addresses aren't split)
        try:
            net = ipaddress.ip_network(s, strict=False)
            if net.num_addresses == 1:
                ips.append(str(net.network_address))
            elif net.num_addresses <= 4096:
                for h in net.hosts():
                    ips.append(str(h))
            else:
                log(f"[!] 网段过大 ({net.num_addresses} 个地址)，已跳过避免内存溢出: {s}")
            continue
        except ValueError:
            pass
        # IPv4:port or unbracketed IPv6:port (e.g. 2606:4700:4407:4cf6:3e2a:23ed:2832:1bec:443)
        if ":" in s:
            host, p = s.rsplit(":", 1)
            if p.isdigit() and 1 <= int(p) <= 65535:
                try:
                    ip_norm = str(ipaddress.ip_address(host))
                    direct_pairs.append((ip_norm, int(p)))
                    continue
                except ValueError:
                    if s.count(":") == 1 and host:
                        direct_pairs.append((host, int(p)))
                        continue
        log(f"[!] 忽略无效目标: {s}")
    return list(dict.fromkeys(ips)), list(dict.fromkeys(direct_pairs))


async def tcp_probe(ip: str, port: int, timeout: float, sem: asyncio.Semaphore):
    if STATE["stop_flag"]:
        return None
    async with sem:
        if STATE["stop_flag"]:
            return None
        writer = None
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            return (ip, port)
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


async def check_proxy(ip: str, port: int, timeout: float, ssl_ctx: ssl.SSLContext, sem: asyncio.Semaphore):
    if STATE["stop_flag"]:
        return None
    async with sem:
        if STATE["stop_flag"]:
            return None
        t0 = time.monotonic()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=timeout,
            )
            tcp_ms = int((time.monotonic() - t0) * 1000)
            await asyncio.wait_for(
                writer.start_tls(ssl_ctx, server_hostname=PROBE_HOST),
                timeout=timeout,
            )
            writer.write(PROBE_REQ)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            raw = bytearray()
            while len(raw) < 16384:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                raw.extend(chunk)
            total_ms = int((time.monotonic() - t0) * 1000)

            sep = raw.find(b"\r\n\r\n")
            if sep < 0:
                return None
            header_text = raw[:sep].decode("latin-1", errors="replace")
            body_bytes = bytes(raw[sep + 4:])
            m = re.match(r"HTTP/\d\.\d\s+(\d{3})", header_text)
            if not m or int(m.group(1)) != 200:
                return None

            if re.search(r"(?im)^transfer-encoding:\s*chunked\b", header_text):
                body_bytes = decode_chunked(body_bytes)

            payload = json.loads(body_bytes.decode("utf-8", errors="replace"))
            exit_ip = pick_exit_ip(payload)
            if not exit_ip:
                return None

            return {
                "target": format_target(ip, port),
                "ip": ip,
                "port": port,
                "tcp_ms": tcp_ms,
                "latency_ms": total_ms,
                "exit_ip": exit_ip,
                "colo": payload.get("colo") or payload.get("country") or payload.get("region") or "",
                "asn": payload.get("asn") or payload.get("asOrganization") or "",
                "speed_mbps": None,
            }
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


async def speed_test_one(ip: str, port: int, max_sec: float = 10.0):
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    for host, path, extra_hdr in SPEED_ENDPOINTS:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ssl_ctx, server_hostname=host),
                timeout=5.0,
            )
            req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n{extra_hdr}Accept-Encoding: identity\r\nConnection: close\r\n\r\n".encode("utf-8")
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=5.0)

            t_start = time.monotonic()
            total_bytes = 0
            header_done = False
            buf = bytearray()
            failed_status = False
            while True:
                elapsed = time.monotonic() - t_start
                if elapsed >= max_sec:
                    break
                chunk = await asyncio.wait_for(reader.read(65536), timeout=4.0)
                if not chunk:
                    break
                if not header_done:
                    buf.extend(chunk)
                    sep = buf.find(b"\r\n\r\n")
                    if sep >= 0:
                        header_done = True
                        hdr = bytes(buf[:sep]).decode("latin-1", errors="replace")
                        if not re.match(r"HTTP/\d\.\d\s+(?:200|206)", hdr):
                            failed_status = True
                            break
                        total_bytes += len(buf) - (sep + 4)
                        t_start = time.monotonic()
                        buf.clear()
                else:
                    total_bytes += len(chunk)
            if failed_status or total_bytes <= 0:
                continue
            dur = max(0.1, time.monotonic() - t_start)
            return round((total_bytes * 8) / dur / 1_000_000, 2)
        except Exception:
            continue
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass
    return 0.0


async def run_scan_async(targets_text: str, ports_str: str, tcp_conc: int, tcp_timeout: float, verify_conc: int, verify_timeout: float, auto_speed: bool):
    loop = asyncio.get_running_loop()
    with STATE["lock"]:
        STATE["loop"] = loop
        STATE["active_tasks"] = set()

    ips, direct_pairs = expand_targets(targets_text)
    ports = parse_ports(ports_str)
    if not ips and not direct_pairs:
        log("[-] 未识别到有效 IP 或 IP:Port")
        return

    open_pairs = list(direct_pairs)
    t0 = time.monotonic()

    if ips and ports:
        if len(ports) <= 32:
            for ip in ips:
                for p in ports:
                    open_pairs.append((ip, p))
            log(f"[*] 少端口模式：跳过 TCP 预扫，直接验证 {len(open_pairs)} 个目标")
        else:
            total_tcp = len(ips) * len(ports)
            log(f"[*] Stage 1: 开始 TCP 端口扫描 ({len(ips)} 个 IP × {len(ports)} 端口 = {total_tcp})...")
            pair_iter = ((ip, p) for ip in ips for p in ports)
            done = 0
            found_tcp = 0
            step_report = max(1, min(300, total_tcp // 50 or 1))
            t_s1 = time.monotonic()

            async def tcp_worker():
                nonlocal done, found_tcp
                while not STATE["stop_flag"]:
                    try:
                        ip, p = next(pair_iter)
                    except StopIteration:
                        return
                    writer = None
                    try:
                        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, p), timeout=tcp_timeout)
                        open_pairs.append((ip, p))
                        found_tcp += 1
                    except asyncio.CancelledError:
                        return
                    except Exception:
                        pass
                    finally:
                        if writer is not None:
                            try:
                                writer.close()
                            except Exception:
                                pass
                    done += 1
                    if done % step_report == 0 or done == total_tcp:
                        pct = int(done * 50 / total_tcp)
                        elapsed = max(0.01, time.monotonic() - t_s1)
                        eta = fmt_eta((total_tcp - done) * elapsed / done)
                        rem_ports = total_tcp - done
                        rem_ips = max(0, len(ips) - int(done / max(1, len(ports))))
                        set_progress(pct, f"Stage 1 端口扫描 {done}/{total_tcp} (还剩 {rem_ports} 端口 / 约 {rem_ips} IP) · 开放 {found_tcp} · 预计剩余 {eta}")

            workers = [asyncio.create_task(tcp_worker()) for _ in range(min(tcp_conc, total_tcp))]
            with STATE["lock"]:
                STATE["active_tasks"] = set(workers)
            await asyncio.gather(*workers, return_exceptions=True)
            with STATE["lock"]:
                STATE["active_tasks"] = set()
            log(f"[*] Stage 1 完成：共发现 {found_tcp} 个开放端口")

    open_pairs = list(dict.fromkeys(open_pairs))
    if not open_pairs or STATE["stop_flag"]:
        if not STATE["stop_flag"]:
            log("[-] 未发现开放端口，扫描结束。")
        return

    log(f"[*] Stage 2: 开始 ProxyIP 有效性校验 ({len(open_pairs)} 个目标)...")
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    vsem = asyncio.Semaphore(verify_conc)
    vtasks = [asyncio.create_task(check_proxy(ip, p, verify_timeout, ssl_ctx, vsem)) for ip, p in open_pairs]
    with STATE["lock"]:
        STATE["active_tasks"] = set(vtasks)

    done = 0
    total_v = len(vtasks)
    t_v0 = time.monotonic()
    for coro in asyncio.as_completed(vtasks):
        try:
            res = await coro
        except asyncio.CancelledError:
            res = None
        done += 1
        if res and not STATE["stop_flag"]:
            if auto_speed:
                set_progress(50 + int(done * 50 / total_v), f"正在测速 {res['target']} · 验证 {done}/{total_v} (还剩 {total_v - done} 个)")
                res["speed_mbps"] = await speed_test_one(res["ip"], res["port"])
            with STATE["lock"]:
                STATE["results"].append(res)
                STATE["results"].sort(key=lambda x: (-(x["speed_mbps"] or -1), x.get("tcp_ms", x["latency_ms"])))
            spd = f"  speed={res['speed_mbps']}Mbps" if res["speed_mbps"] is not None else ""
            log(f"[+] VALID {res['target']:<22} tcp={res['tcp_ms']}ms total={res['latency_ms']}ms{spd}  exit={res['exit_ip']}  {res['colo']} {res['asn']}")
        if done % max(1, min(10, total_v // 20 or 1)) == 0 or done == total_v:
            with STATE["lock"]:
                hit_n = len(STATE["results"])
            if not STATE["stop_flag"]:
                elapsed = max(0.01, time.monotonic() - t_v0)
                eta = fmt_eta((total_v - done) * elapsed / done)
                set_progress(50 + int(done * 50 / total_v), f"Stage 2 验证 {done}/{total_v} (还剩 {total_v - done} 个) · 命中 {hit_n} · 预计剩余 {eta}")
        if STATE["stop_flag"]:
            for t in vtasks:
                t.cancel()
            break

    with STATE["lock"]:
        STATE["active_tasks"] = set()
        STATE["loop"] = None
        hit_n = len(STATE["results"])
    if not STATE["stop_flag"]:
        elapsed = time.monotonic() - t0
        log(f"[OK] 扫描完成！耗时 {elapsed:.1f}s | 有效 ProxyIP {hit_n}")
        set_progress(100, f"完成（耗时 {elapsed:.1f}s，命中 {hit_n}）")


def scan_worker(*args):
    try:
        asyncio.run(run_scan_async(*args))
    finally:
        with STATE["lock"]:
            STATE["running"] = False


async def speed_all_async(targets):
    total = len(targets)
    for idx, item in enumerate(targets, 1):
        if STATE["stop_flag"]:
            break
        set_progress(int((idx - 1) * 100 / total), f"正在测速 {idx}/{total} (还剩 {total - idx + 1} 个): {item['target']}")
        mbps = await speed_test_one(item["ip"], item["port"])
        with STATE["lock"]:
            for r in STATE["results"]:
                if r["target"] == item["target"]:
                    r["speed_mbps"] = mbps
            STATE["results"].sort(key=lambda x: (-(x["speed_mbps"] or -1), x["latency_ms"]))
        log(f"[SPEED] 测速 {item['target']} -> {mbps} Mbps")
    set_progress(100, "全部测速完成")


def speed_worker(targets):
    try:
        asyncio.run(speed_all_async(targets))
    finally:
        with STATE["lock"]:
            STATE["speeding"] = False


HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxyIP 全端口扫描与测速工具 (Windows 本地版)</title>
<style>
  :root{--bg:#0b1120;--card:#131c31;--bd:#24324d;--tx:#e2e8f0;--mut:#94a3b8;--pri:#0ea5e9;--pri-h:#0284c7}
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--tx);margin:0;padding:24px}
  .wrap{max-width:1050px;margin:0 auto}
  h1{font-size:21px;margin:0 0 16px;color:#38bdf8;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .badge{padding:3px 10px;border-radius:999px;font-size:12px;background:#0c4a6e;color:#7dd3fc;font-weight:500}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:16px}
  label{display:flex;justify-content:space-between;align-items:center;font-size:13px;color:var(--mut);margin-bottom:8px;gap:8px;flex-wrap:wrap}
  textarea,input{width:100%;background:#090e1a;color:#f8fafc;border:1px solid var(--bd);border-radius:8px;padding:10px 12px;font-family:ui-monospace,Consolas,monospace;font-size:13px;outline:none}
  textarea:focus,input:focus{border-color:var(--pri)}
  textarea{min-height:105px;resize:vertical}
  .row{display:grid;grid-template-columns:1.4fr 1fr 1fr 1fr;gap:12px;margin-top:12px}
  @media(max-width:780px){.row{grid-template-columns:1fr 1fr}}
  .chips{display:flex;gap:6px;flex-wrap:wrap}
  .chip{background:#1e293b;color:#cbd5e1;border:1px solid #334155;border-radius:6px;padding:3px 9px;font-size:11px;cursor:pointer}
  .chip:hover{border-color:var(--pri);color:#fff}
  .btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap;align-items:center}
  button{border:0;border-radius:8px;padding:9px 15px;font-weight:600;cursor:pointer;font-size:13px;transition:transform .08s,opacity .15s}
  button:active{transform:scale(.97)}
  .primary{background:var(--pri);color:#fff}.primary:hover{background:var(--pri-h)}.primary:disabled{opacity:.45;cursor:not-allowed}
  .warn{background:#f59e0b;color:#111827}.warn:hover{background:#d97706}.warn:disabled{opacity:.45;cursor:not-allowed}
  .danger{background:#dc2626;color:#fff}.danger:hover{background:#b91c1c}.danger:disabled{opacity:.45;cursor:not-allowed}
  .ghost{background:#1e293b;color:#e2e8f0;border:1px solid #334155}.ghost:hover{background:#293548}
  .chk{display:flex;align-items:center;gap:6px;font-size:13px;color:var(--tx);cursor:pointer;user-select:none}
  .chk input{width:auto;margin:0}
  .prog-wrap{margin-top:14px;background:#090e1a;border:1px solid var(--bd);border-radius:999px;height:10px;overflow:hidden}
  .prog-bar{height:100%;width:0%;background:linear-gradient(90deg,#0284c7,#38bdf8);transition:width .2s ease}
  .prog-meta{display:flex;justify-content:space-between;font-size:12px;color:var(--mut);margin-top:6px}
  pre{background:#090e1a;border:1px solid var(--bd);border-radius:8px;padding:12px;height:200px;overflow:auto;font-size:12px;line-height:1.5;margin:0;white-space:pre-wrap;font-family:ui-monospace,Consolas,monospace}
  table{width:100%;border-collapse:collapse;font-size:13px;font-family:ui-monospace,Consolas,monospace}
  th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--bd)}
  th{color:var(--mut);font-weight:600}
  tbody tr:hover{background:#1a2742}
  .spd{color:#34d399;font-weight:700}
  .toast{position:fixed;right:20px;bottom:20px;background:#0284c7;color:#fff;padding:10px 16px;border-radius:8px;font-size:13px;font-weight:500;opacity:0;transform:translateY(8px);transition:all .2s;pointer-events:none;z-index:99}
  .toast.show{opacity:1;transform:translateY(0)}
</style>
</head>
<body>
<div class="wrap">
  <h1>ProxyIP 本地全端口扫描与测速工具 <span class="badge">免安装 Npcap · 内置测速</span></h1>

  <div class="card">
    <label>
      <span>目标列表（单 IP / 多 IP / CIDR / IP:Port，Ctrl+Enter 快速开始）</span>
      <span class="chips">
        <span class="chip" onclick="setPorts('1-65535')">全端口 1-65535</span>
        <span class="chip" onclick="setPorts('443,2053,2083,2087,2096,8443')">CF 常用 TLS 端口</span>
        <span class="chip" onclick="document.getElementById('targets').value=''">清空</span>
      </span>
    </label>
    <textarea id="targets" placeholder="例如:&#10;101.201.180.210&#10;101.201.180.210:57375"></textarea>
    <div class="row">
      <div><label>端口范围</label><input id="ports" value="1-65535"></div>
      <div><label>TCP 端口扫描并发</label><input id="tcpConc" type="number" value="600"></div>
      <div><label>TCP 超时(秒)</label><input id="tcpTimeout" type="number" step="0.1" value="0.8"></div>
      <div><label>ProxyIP 验证并发</label><input id="verifyConc" type="number" value="150"></div>
    </div>
    <div class="btns">
      <button id="startBtn" class="primary" onclick="startScan()">开始扫描</button>
      <button id="stopBtn" class="danger" onclick="stopScan()" disabled>停止</button>
      <button id="speedAllBtn" class="warn" onclick="speedAll()">一键测速全部</button>
      <button class="ghost" onclick="copyValid()">复制全部 IP:Port</button>
      <button class="ghost" onclick="exportTxt()">导出 TXT</button>
      <label class="chk"><input type="checkbox" id="autoSpeed" checked>命中后自动测速</label>
    </div>
    <div class="prog-wrap"><div id="progBar" class="prog-bar"></div></div>
    <div class="prog-meta"><span id="stageTxt">空闲</span><span id="pctTxt">0%</span></div>
  </div>

  <div class="card">
    <label><span>有效 ProxyIP 结果 (<b id="hitCount">0</b>) — 已按测速/延迟自动排序</span><span style="font-size:12px">点击 IP 可复制</span></label>
    <table>
      <thead><tr><th>IP:Port</th><th>TCP 延迟</th><th>代理耗时</th><th>下载测速</th><th>出口 IP</th><th>地区 / ASN</th><th>操作</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>

  <div class="card">
    <label><span>实时日志</span><span class="chip" onclick="document.getElementById('logs').textContent=''">清屏</span></label>
    <pre id="logs"></pre>
  </div>
</div>
<div id="toast" class="toast"></div>

<script>
let lastResults = [];
let lastSig = '';
let logCursor = 0;
let timer = null;

function toast(msg){
  const el = document.getElementById('toast');
  el.textContent = msg; el.classList.add('show');
  clearTimeout(toast._t); toast._t = setTimeout(()=>el.classList.remove('show'), 1800);
}
function setPorts(v){ document.getElementById('ports').value = v; toast('端口已切换为 ' + v); }
document.getElementById('targets').addEventListener('keydown', e=>{
  if((e.ctrlKey || e.metaKey) && e.key === 'Enter') startScan();
});

async function startScan(){
  const targets = document.getElementById('targets').value.trim();
  if(!targets) return toast('请先输入目标 IP 或 IP:Port');
  document.getElementById('logs').textContent = '';
  logCursor = 0; lastSig = '';
  const res = await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    targets,
    ports: document.getElementById('ports').value.trim() || '1-65535',
    tcp_conc: Number(document.getElementById('tcpConc').value)||600,
    tcp_timeout: Number(document.getElementById('tcpTimeout').value)||0.8,
    verify_conc: Number(document.getElementById('verifyConc').value)||150,
    auto_speed: document.getElementById('autoSpeed').checked
  })});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '启动失败');
  toast('扫描已启动');
  schedulePoll(200);
}

async function stopScan(){ await fetch('/api/stop',{method:'POST'}); toast('正在停止...'); schedulePoll(200); }

async function speedAll(){
  const res = await fetch('/api/speed_all',{method:'POST'});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '无法测速');
  toast('开始批量测速');
  schedulePoll(250);
}

async function speedOne(target){
  const res = await fetch('/api/speed_one',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target})});
  const d = await res.json();
  if(!res.ok) return toast(d.error || '测速失败');
  toast('已触发测速 ' + target);
  schedulePoll(250);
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
  a.href = URL.createObjectURL(blob); a.download = 'proxyip_valid.txt'; a.click();
}

function schedulePoll(ms){ clearTimeout(timer); timer = setTimeout(poll, ms); }

async function poll(){
  let nextMs = 1500;
  try{
    const res = await fetch('/api/status?since=' + logCursor);
    const d = await res.json();
    const busy = d.running || d.speeding;
    document.getElementById('startBtn').disabled = busy;
    document.getElementById('speedAllBtn').disabled = busy || !(d.results && d.results.length);
    document.getElementById('stopBtn').disabled = !busy;
    document.getElementById('progBar').style.width = (d.progress || 0) + '%';
    document.getElementById('pctTxt').textContent = (d.progress || 0) + '%';
    document.getElementById('stageTxt').textContent = d.stage || '空闲';
    nextMs = busy ? 400 : 2500;

    if(d.logs && d.logs.length){
      const logEl = document.getElementById('logs');
      const atBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 36;
      logEl.textContent += (logEl.textContent ? '\n' : '') + d.logs.join('\n');
      logCursor = d.next_since;
      if(atBottom) logEl.scrollTop = logEl.scrollHeight;
    }

    const results = d.results || [];
    const sig = results.map(r=>`${r.target}:${r.tcp_ms}:${r.latency_ms}:${r.speed_mbps}`).join('|');
    if(sig !== lastSig){
      lastSig = sig;
      lastResults = results;
      document.getElementById('hitCount').textContent = results.length;
      document.getElementById('tbody').innerHTML = results.map(r=>{
        const spd = r.speed_mbps === null ? '<span style="color:#64748b">未测速</span>' : `<span class="spd">${r.speed_mbps} Mbps</span>`;
        return `<tr>
          <td style="cursor:pointer" onclick="copyText('${r.target}','已复制 ${r.target}')">${r.target}</td>
          <td>${r.tcp_ms ?? r.latency_ms} ms</td>
          <td style="color:#94a3b8">${r.latency_ms} ms</td>
          <td>${spd}</td>
          <td>${r.exit_ip}</td>
          <td>${r.colo||''} ${r.asn||''}</td>
          <td><span class="chip" onclick="speedOne('${r.target}')">测速</span></td>
        </tr>`;
      }).join('');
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
            try:
                since = max(0, int((urlparse(self.path).query or "since=0").split("since=")[-1].split("&")[0]))
            except ValueError:
                since = 0
            with STATE["lock"]:
                base = STATE["log_offset"]
                total = base + len(STATE["logs"])
                rel = max(0, since - base)
                delta = STATE["logs"][rel:] if rel < len(STATE["logs"]) else []
                self.send_json(200, {
                    "running": STATE["running"],
                    "speeding": STATE["speeding"],
                    "progress": STATE["progress"],
                    "stage": STATE["stage"],
                    "logs": delta,
                    "next_since": total,
                    "results": list(STATE["results"]),
                })
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        data = json.loads(self.rfile.read(ln).decode("utf-8")) if ln else {}
        if self.path == "/api/start":
            with STATE["lock"]:
                if STATE["running"] or STATE["speeding"]:
                    return self.send_json(409, {"error": "当前有任务正在运行"})
                STATE["running"] = True
                STATE["stop_flag"] = False
                STATE["logs"] = ["[*] 正在启动扫描任务..."]
                STATE["log_offset"] = 0
                STATE["results"] = []
                STATE["progress"] = 1
                STATE["stage"] = "初始化..."
            t = threading.Thread(
                target=scan_worker,
                args=(
                    str(data.get("targets", "")),
                    str(data.get("ports", "1-65535")),
                    max(50, min(int(data.get("tcp_conc", 600)), 2000)),
                    max(0.2, min(float(data.get("tcp_timeout", 0.8)), 5.0)),
                    max(10, min(int(data.get("verify_conc", 150)), 500)),
                    6.0,
                    bool(data.get("auto_speed", True)),
                ),
                daemon=True,
            )
            t.start()
            return self.send_json(200, {"ok": True})
        elif self.path == "/api/stop":
            with STATE["lock"]:
                STATE["stop_flag"] = True
                STATE["stage"] = "已停止"
                loop = STATE["loop"]
                tasks = list(STATE["active_tasks"])
            if loop and tasks:
                try:
                    loop.call_soon_threadsafe(lambda: [t.cancel() for t in tasks])
                except Exception:
                    pass
            log("[!] 用户手动停止任务")
            return self.send_json(200, {"ok": True})
        elif self.path == "/api/speed_all":
            with STATE["lock"]:
                if STATE["running"] or STATE["speeding"]:
                    return self.send_json(409, {"error": "当前有任务正在运行"})
                if not STATE["results"]:
                    return self.send_json(400, {"error": "暂无有效结果"})
                STATE["speeding"] = True
                STATE["stop_flag"] = False
                targets = [dict(r) for r in STATE["results"]]
            threading.Thread(target=speed_worker, args=(targets,), daemon=True).start()
            return self.send_json(200, {"ok": True})
        elif self.path == "/api/speed_one":
            target = str(data.get("target", ""))
            with STATE["lock"]:
                if STATE["running"] or STATE["speeding"]:
                    return self.send_json(409, {"error": "当前有任务正在运行"})
                match = [dict(r) for r in STATE["results"] if r["target"] == target]
                if not match:
                    return self.send_json(404, {"error": "未找到目标"})
                STATE["speeding"] = True
                STATE["stop_flag"] = False
            threading.Thread(target=speed_worker, args=(match,), daemon=True).start()
            return self.send_json(200, {"ok": True})
        self.send_json(404, {"error": "not found"})


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"[OK] ProxyIP 本地扫描与测速工具已启动: {url}", flush=True)
    print("[*] 关闭此窗口即可退出程序。", flush=True)
    threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
