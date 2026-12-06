#!/usr/bin/env python3
import argparse
import asyncio
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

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


async def check_one(ip: str, port: int, timeout: float, ssl_ctx: ssl.SSLContext, sem: asyncio.Semaphore):
    async with sem:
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
            t_tls = int((time.monotonic() - t0) * 1000)

            writer.write(PROBE_REQ)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            raw = bytearray()
            content_len = None
            is_chunked = False
            sep = -1
            while len(raw) < 16384:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                raw.extend(chunk)
                if sep < 0:
                    sep = raw.find(b"\r\n\r\n")
                    if sep >= 0:
                        hdr = raw[:sep].decode("latin-1", errors="replace")
                        m_cl = re.search(r"(?im)^content-length:\s*(\d+)\b", hdr)
                        if m_cl:
                            content_len = int(m_cl.group(1))
                        is_chunked = bool(re.search(r"(?im)^transfer-encoding:\s*chunked\b", hdr))
                if sep >= 0:
                    body_len = len(raw) - (sep + 4)
                    if content_len is not None and body_len >= content_len:
                        break
                    if is_chunked and (raw.endswith(b"\r\n0\r\n\r\n") or raw[sep + 4:].startswith(b"0\r\n\r\n")):
                        break
            total_ms = int((time.monotonic() - t0) * 1000)

            if sep < 0:
                return None
            header_text = raw[:sep].decode("latin-1", errors="replace")
            body_bytes = bytes(raw[sep + 4:sep + 4 + content_len] if content_len is not None else raw[sep + 4:])

            m = re.match(r"HTTP/\d\.\d\s+(\d{3})", header_text)
            status = int(m.group(1)) if m else 0
            if status != 200:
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
                "tls_ms": t_tls,
                "exit_ip": exit_ip,
                "colo": payload.get("colo") or payload.get("country") or payload.get("region") or "",
                "asn": payload.get("asn") or payload.get("asOrganization") or "",
                "raw": payload,
            }
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


def parse_ports_list(ports_str: str):
    """If port spec is a small explicit list (<= 32 ports), return list[int] to skip masscan."""
    if "-" in ports_str:
        return None
    ports = []
    for part in ports_str.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit() or not (1 <= int(part) <= 65535):
            return None
        ports.append(int(part))
    return ports if 0 < len(ports) <= 32 else None


def format_target(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def expand_targets(items):
    v4_nets = []
    v6_ips = []
    direct_pairs = []
    for raw in items:
        s = raw.strip().split("#")[0].strip()
        if not s:
            continue
        if s.startswith("["):
            m = re.match(r"^\[([^\]]+)\](?::(\d{1,5}))?$", s)
            if m:
                host, p = m.group(1), m.group(2)
                try:
                    ip_norm = str(ipaddress.ip_address(host))
                    if p and 1 <= int(p) <= 65535:
                        direct_pairs.append((ip_norm, int(p)))
                    else:
                        v6_ips.append(ip_norm)
                    continue
                except ValueError:
                    pass
        try:
            net = ipaddress.ip_network(s, strict=False)
            if net.version == 6:
                if net.num_addresses == 1:
                    v6_ips.append(str(net.network_address))
                elif net.num_addresses <= 4096:
                    v6_ips.extend(str(h) for h in net.hosts())
                else:
                    print(f"[!] IPv6 网段过大已跳过: {s}", flush=True)
            else:
                v4_nets.append(s)
            continue
        except ValueError:
            pass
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
        if "." in s and "/" not in s and " " not in s and not s.startswith("."):
            try:
                infos = socket.getaddrinfo(s, None, type=socket.SOCK_STREAM)
                resolved = list(dict.fromkeys(info[4][0].split("%")[0] for info in infos))
                if resolved:
                    for rip in resolved:
                        try:
                            ip_obj = ipaddress.ip_address(rip)
                            if ip_obj.version == 6:
                                v6_ips.append(str(ip_obj))
                            else:
                                v4_nets.append(str(ip_obj))
                        except ValueError:
                            pass
                    print(f"[*] 域名解析 {s} -> {', '.join(resolved)}", flush=True)
                    continue
            except Exception as e:
                print(f"[!] 域名解析失败 {s}: {e}", flush=True)
                continue
        print(f"[!] 忽略无效目标: {s}", flush=True)
    return v4_nets, list(dict.fromkeys(v6_ips)), list(dict.fromkeys(direct_pairs))


def fmt_eta(sec: float) -> str:
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def detect_v4_iface():
    """Detect IPv4 egress interface when default route lives in a non-main table (e.g. WARP)."""
    try:
        r0 = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=3)
        if r0.stdout.strip():
            return None
        r1 = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=3)
        m = re.search(r"\bdev\s+(\S+)", r1.stdout)
        return m.group(1) if m else None
    except Exception:
        return None


def run_masscan(targets, ports: str, rate: int, wait_sec: int = 2):
    if not shutil.which("masscan"):
        raise RuntimeError("masscan 未安装，请先执行 apt-get install -y masscan")

    total_ips = 0
    for t in targets:
        try:
            total_ips += ipaddress.ip_network(t, strict=False).num_addresses
        except ValueError:
            total_ips += 1

    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as tf:
        for t in targets:
            tf.write(t + "\n")
        target_file = tf.name

    out_file = target_file + ".out"
    try:
        cmd = [
            "masscan",
            "-iL", target_file,
            "-p", ports,
            "--rate", str(rate),
            "--wait", str(wait_sec),
            "-oL", out_file,
        ]
        iface = detect_v4_iface()
        if iface:
            cmd.extend(["--interface", iface])
            print(f"[*] 检测到非默认路由表接口，自动指定 --interface {iface}", flush=True)
        print(f"[*] Stage 1: masscan 全端口扫描 ({total_ips} 个 IP, 端口 {ports}, 速率 {rate} pps)...", flush=True)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        buf = bytearray()
        last_pct = -1
        other_lines = []
        while True:
            ch = proc.stdout.read(1)
            if not ch:
                break
            if ch in (b"\r", b"\n"):
                line = buf.decode("utf-8", errors="ignore").strip()
                buf.clear()
                if not line:
                    continue
                if "rate:" in line or "found=" in line:
                    m = re.search(r"(\d+\.\d+)%\s+done", line)
                    if m:
                        pct_f = float(m.group(1))
                        pct = int(pct_f)
                        if pct != last_pct and (pct % 2 == 0 or pct == 100):
                            last_pct = pct
                            done_ips = min(total_ips, round(total_ips * pct_f / 100.0))
                            rem_ips = max(0, total_ips - done_ips)
                            m_rem = re.search(r"(\d+:\d+:\d+)\s+remaining", line)
                            rem_t = m_rem.group(1) if m_rem else "--"
                            m_fnd = re.search(r"found=(\d+)", line)
                            fnd = m_fnd.group(1) if m_fnd else "0"
                            msg = f"Stage 1 扫描 {pct_f:.1f}% · 约 {done_ips}/{total_ips} 个IP (还剩 {rem_ips} 个) · 开放 {fnd} · 预计剩余 {rem_t}"
                            print(f"PROGRESS:1:{pct}:{msg}", flush=True)
                    else:
                        print(f"    {line}", flush=True)
                else:
                    other_lines.append(line)
            else:
                buf.extend(ch)
        rc = proc.wait()
        if rc != 0:
            for ol in other_lines[-10:]:
                print(f"[!] masscan: {ol}", flush=True)
            raise RuntimeError(f"masscan 退出码 {rc}")

        pairs = []
        if os.path.exists(out_file):
            with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.strip().split()
                    if len(parts) >= 4 and parts[0] == "open" and parts[1] == "tcp":
                        pairs.append((parts[3], int(parts[2])))
        return list(dict.fromkeys(pairs))
    finally:
        for p in (target_file, out_file):
            if os.path.exists(p):
                os.remove(p)


def save_results(out_path: Path, valid: list):
    ordered = sorted(valid, key=lambda x: x["latency_ms"])
    tmp_txt = out_path.with_suffix(".txt.tmp")
    tmp_json = out_path.with_suffix(".json.tmp")
    with open(tmp_txt, "w", encoding="utf-8") as f:
        for item in ordered:
            f.write(item["target"] + "\n")
    with open(tmp_json, "w", encoding="utf-8") as f:
        json.dump(ordered, f, ensure_ascii=False, indent=2)
    os.replace(tmp_txt, out_path)
    os.replace(tmp_json, out_path.with_suffix(".json"))


async def verify_all(pairs, concurrency: int, timeout: float, out_path: Path):
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    sem = asyncio.Semaphore(concurrency)
    tasks = [asyncio.create_task(check_one(ip, port, timeout, ssl_ctx, sem)) for ip, port in pairs]

    valid = []
    done = 0
    total = len(tasks)
    t_v0 = time.monotonic()
    for coro in asyncio.as_completed(tasks):
        res = await coro
        done += 1
        if res:
            valid.append(res)
            save_results(out_path, valid)
            print(
                f"[+] VALID {res['target']:<22} tcp={res.get('tcp_ms', '-')}ms total={res['latency_ms']}ms  exit={res['exit_ip']}  {res['colo']} {res['asn']}",
                flush=True,
            )
        if done % max(1, min(10, total // 20 or 1)) == 0 or done == total:
            pct = int(done * 100 / total)
            elapsed = max(0.01, time.monotonic() - t_v0)
            eta = fmt_eta((total - done) * elapsed / done)
            print(f"PROGRESS:2:{pct}:Stage 2 验证 {done}/{total} (还剩 {total - done} 个) · 命中 {len(valid)} · 预计剩余 {eta}", flush=True)
    return sorted(valid, key=lambda x: x["latency_ms"])


def raise_nofile_limit(target: int = 65535) -> int:
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        new_soft = min(target, hard) if hard > 0 else target
        if new_soft > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
            return new_soft
        return soft
    except Exception:
        return 1024


async def scan_v6_ports(v6_ips, ports_str: str, conc: int = 1200, timeout: float = 0.45, label: str = "IPv6"):
    nofile = raise_nofile_limit(65535)
    conc = max(200, min(conc, max(200, nofile - 128)))
    ports = []
    for part in ports_str.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            if a.strip().isdigit() and b.strip().isdigit():
                ports.extend(range(int(a.strip()), int(b.strip()) + 1))
        elif part.isdigit():
            ports.append(int(part))
    total = len(v6_ips) * len(ports)
    if total == 0:
        return []
    pair_iter = ((ip, p) for ip in v6_ips for p in ports)
    found = []
    done = 0
    step_report = max(1, min(1000, total // 40 or 1))
    t0 = time.monotonic()

    async def worker():
        nonlocal done
        while True:
            try:
                ip, p = next(pair_iter)
            except StopIteration:
                return
            writer = None
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, p), timeout=timeout)
                found.append((ip, p))
            except Exception:
                pass
            finally:
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:
                        pass
            done += 1
            if done % step_report == 0 or done == total:
                pct = int(done * 100 / total)
                elapsed = max(0.01, time.monotonic() - t0)
                eta = fmt_eta((total - done) * elapsed / done)
                print(f"PROGRESS:1:{pct}:Stage 1 {label}扫描 {done}/{total} (还剩 {total - done} 个) · 开放 {len(found)} · 预计剩余 {eta}", flush=True)

    workers = [asyncio.create_task(worker()) for _ in range(min(conc, total))]
    await asyncio.gather(*workers, return_exceptions=True)
    return found


def main():
    parser = argparse.ArgumentParser(description="批量 IP 全端口 (1-65535) ProxyIP 扫描与验证工具 (参考 CheckProxyIP)")
    parser.add_argument("targets", nargs="*", help="目标 IP / CIDR / IP:Port（支持多个，含 IPv6）")
    parser.add_argument("-f", "--file", help="从文件读取目标列表（每行一个 IP / CIDR / IP:Port）")
    parser.add_argument("-p", "--ports", default="1-65535", help="扫描端口范围，默认 1-65535")
    parser.add_argument("-r", "--rate", type=int, default=10000, help="masscan 发包速率 (pps)，默认 10000")
    parser.add_argument("-c", "--concurrency", type=int, default=150, help="ProxyIP TLS/HTTP 验证并发数，默认 150")
    parser.add_argument("-t", "--timeout", type=float, default=6.0, help="单端口验证超时时间(秒)，默认 6.0")
    parser.add_argument("-o", "--output", default="/opt/proxyip-scanner/results/latest_valid.txt", help="输出有效 IP:Port 文件路径")
    args = parser.parse_args()

    raw_items = list(args.targets)
    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
            raw_items.extend(f.read().splitlines())

    if not raw_items:
        parser.print_help()
        sys.exit(1)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    save_results(out_path, [])

    v4_nets, v6_ips, direct_pairs = expand_targets(raw_items)
    open_pairs = list(direct_pairs)

    t_start = time.monotonic()
    small_ports = parse_ports_list(args.ports)
    if v4_nets:
        if small_ports is not None and len(v4_nets) <= 64:
            for net_str in v4_nets:
                net = ipaddress.ip_network(net_str, strict=False)
                if net.num_addresses <= 256:
                    for ip_obj in net.hosts() if net.num_addresses > 2 else [net.network_address]:
                        for pt in small_ports:
                            open_pairs.append((str(ip_obj), pt))
            print(f"[*] 少端口模式(IPv4): 跳过 masscan，直接并发检测 {len(open_pairs)} 个目标...", flush=True)
        else:
            try:
                scanned = run_masscan(v4_nets, args.ports, args.rate)
                print(f"[*] Stage 1 (IPv4) 完成: 共发现 {len(scanned)} 个开放端口", flush=True)
                open_pairs.extend(scanned)
            except Exception as e:
                print(f"[!] masscan 不可用 ({e})，自动切换为异步 TCP 扫描...", flush=True)
                v4_ips = []
                for net_str in v4_nets:
                    net = ipaddress.ip_network(net_str, strict=False)
                    if net.num_addresses <= 4096:
                        v4_ips.extend(str(h) for h in (net.hosts() if net.num_addresses > 2 else [net.network_address]))
                if v4_ips:
                    open_pairs.extend(asyncio.run(scan_v6_ports(v4_ips, args.ports, label="TCP")))

    if v6_ips:
        if small_ports is not None:
            for ip in v6_ips:
                for pt in small_ports:
                    open_pairs.append((ip, pt))
            print(f"[*] 少端口模式(IPv6): 直接并发检测 {len(v6_ips)*len(small_ports)} 个目标...", flush=True)
        else:
            print(f"[*] Stage 1 (IPv6): 异步扫描 {len(v6_ips)} 个 IPv6 地址端口 {args.ports}...", flush=True)
            v6_open = asyncio.run(scan_v6_ports(v6_ips, args.ports))
            print(f"[*] Stage 1 (IPv6) 完成: 共发现 {len(v6_open)} 个开放端口", flush=True)
            open_pairs.extend(v6_open)

    open_pairs = list(dict.fromkeys(open_pairs))
    if not open_pairs:
        print("[-] 未发现任何开放端口，扫描结束。", flush=True)
        sys.exit(0)

    print(f"[*] Stage 2: 开始校验 {len(open_pairs)} 个目标 (探针 {PROBE_HOST}, 并发 {args.concurrency})...", flush=True)
    valid = asyncio.run(verify_all(open_pairs, args.concurrency, args.timeout, out_path))
    save_results(out_path, valid)

    elapsed = time.monotonic() - t_start
    print(f"[✓] 扫描完成！耗时 {elapsed:.1f}s | 检测 {len(open_pairs)} | 有效 ProxyIP {len(valid)}", flush=True)


if __name__ == "__main__":
    main()
