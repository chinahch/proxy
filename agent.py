#!/usr/bin/env python3
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

BASE_DIR = Path("/opt/proxyip-scanner") if Path("/opt/proxyip-scanner").exists() else Path(__file__).resolve().parent
ID_FILE = BASE_DIR / ".agent_id"
OUT_FILE = BASE_DIR / "results" / "latest_valid.txt"
SCAN_SCRIPT = BASE_DIR / "scan.py"
AGENT_SCRIPT = BASE_DIR / "agent.py"

MASTER_URL = os.environ.get("MASTER_URL", "http://127.0.0.1:8900").strip().rstrip("/")
CLUSTER_TOKEN = os.environ.get("CLUSTER_TOKEN", "").strip()
NODE_NAME = os.environ.get("NODE_NAME", "").strip() or socket.gethostname()

STATE = {
    "running": False,
    "task_id": "",
    "progress": 0,
    "stage": "空闲",
    "logs": [],
    "results": [],
    "proc": None,
    "lock": threading.Lock(),
}


def get_agent_id() -> str:
    if ID_FILE.exists():
        val = ID_FILE.read_text(encoding="utf-8").strip()
        if val:
            return val
    val = uuid.uuid4().hex[:12]
    ID_FILE.parent.mkdir(parents=True, exist_ok=True)
    ID_FILE.write_text(val, encoding="utf-8")
    return val


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def check_has_v6() -> bool:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.connect(("2606:4700:4700::1111", 53))
        s.close()
        return True
    except Exception:
        return False


def check_has_masscan() -> bool:
    if not shutil.which("masscan"):
        return False
    try:
        cmd = ["masscan", "1.1.1.1", "-p", "443", "--rate", "100", "--wait", "0"]
        r0 = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=2)
        if not r0.stdout.strip():
            r1 = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=2)
            prev = ""
            for tok in r1.stdout.split():
                if prev == "dev":
                    cmd.extend(["--interface", tok])
                    break
                prev = tok
    except Exception:
        pass
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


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
                STATE["progress"] = int(pct * 0.5) if stage_num == "1" else 50 + int(pct * 0.5)
                STATE["stage"] = msg
                return
        if line.startswith("[✓]"):
            STATE["progress"] = 100
            STATE["stage"] = line.replace("[✓] ", "")
        STATE["logs"].append(line)
        if len(STATE["logs"]) > 400:
            STATE["logs"] = STATE["logs"][-400:]


def read_results():
    detail = OUT_FILE.with_suffix(".json")
    if detail.exists():
        try:
            return json.loads(detail.read_text(encoding="utf-8"))
        except Exception:
            pass
    return []


def run_scan_job(task_id: str, targets: str, ports: str, rate: int, concurrency: int):
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    detail = OUT_FILE.with_suffix(".json")
    if detail.exists():
        detail.unlink()

    tf = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8")
    tf.write(targets)
    tf.close()
    try:
        cmd = [
            sys.executable, "-u", str(SCAN_SCRIPT),
            "-f", tf.name,
            "-p", ports or "1-65535",
            "-r", str(max(100, min(int(rate), 100000))),
            "-c", str(max(10, min(int(concurrency), 500))),
            "-o", str(OUT_FILE),
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, start_new_session=True)
        with STATE["lock"]:
            STATE["proc"] = proc
        for line in proc.stdout:
            append_log(line.rstrip("\n"))
        proc.wait()
    except Exception as e:
        append_log(f"[!] 扫描异常: {e}")
    finally:
        if os.path.exists(tf.name):
            os.remove(tf.name)
        res = read_results()
        with STATE["lock"]:
            STATE["results"] = res
            STATE["running"] = False
            STATE["proc"] = None
            if STATE["progress"] < 100 and "停止" not in STATE["stage"]:
                STATE["progress"] = 100
                STATE["stage"] = "扫描完成"


def post_heartbeat(agent_id: str, local_ip: str, has_v6: bool, has_masscan: bool):
    with STATE["lock"]:
        logs_to_send = list(STATE["logs"])
        STATE["logs"].clear()
        running = STATE["running"]
        task_id = STATE["task_id"]
        progress = STATE["progress"]
        stage = STATE["stage"]

    results = read_results() if running else STATE["results"]
    payload = {
        "id": agent_id,
        "name": NODE_NAME,
        "hostname": socket.gethostname(),
        "ip": local_ip,
        "has_v6": has_v6,
        "has_masscan": has_masscan,
        "running": running,
        "task_id": task_id,
        "progress": progress,
        "stage": stage,
        "logs": logs_to_send,
        "results": results,
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if CLUSTER_TOKEN:
        headers["X-Token"] = CLUSTER_TOKEN
    req = urllib.request.Request(f"{MASTER_URL}/api/agent/heartbeat", data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def do_update(agent_id: str, local_ip: str, has_v6: bool, has_masscan: bool):
    append_log("[*] 收到主控更新指令，正在拉取最新 scan.py 与 agent.py...")
    if shutil.which("apt-get"):
        subprocess.run(
            ["bash", "-c", "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpcap0.8 >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpcap0.8t64 >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpcap-dev >/dev/null 2>&1 || true"],
            timeout=30,
        )
    elif shutil.which("apk"):
        subprocess.run(["apk", "add", "--no-cache", "libpcap-dev"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    headers = {"X-Token": CLUSTER_TOKEN} if CLUSTER_TOKEN else {}
    for fname, dest in [("scan.py", SCAN_SCRIPT), ("agent.py", AGENT_SCRIPT)]:
        req = urllib.request.Request(f"{MASTER_URL}/raw/{fname}", headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            content = resp.read()
        tmp = dest.with_suffix(".py.tmp")
        tmp.write_bytes(content)
        os.replace(tmp, dest)
        os.chmod(dest, 0o755)
    append_log("[✓] 更新完成，正在重启 Agent...")
    try:
        post_heartbeat(agent_id, local_ip, has_v6, has_masscan)
    except Exception:
        pass
    if shutil.which("systemctl") and os.path.exists("/etc/systemd/system/proxyip-agent.service"):
        subprocess.Popen(["systemctl", "restart", "proxyip-agent.service"])
    elif shutil.which("rc-service") and os.path.exists("/etc/init.d/proxyip-agent"):
        subprocess.Popen(["rc-service", "proxyip-agent", "restart"])
    else:
        os.execv(sys.executable, [sys.executable, str(AGENT_SCRIPT)])


def do_uninstall():
    with STATE["lock"]:
        if STATE["proc"]:
            try:
                os.killpg(STATE["proc"].pid, signal.SIGTERM)
            except Exception:
                try:
                    STATE["proc"].terminate()
                except Exception:
                    pass
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "disable", "proxyip-agent.service"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["systemctl", "disable", "proxyip-web.service"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shutil.which("rc-update"):
        subprocess.run(["rc-update", "del", "proxyip-agent", "default"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for f in (
        "/etc/systemd/system/proxyip-agent.service",
        "/etc/systemd/system/proxyip-web.service",
        "/etc/init.d/proxyip-agent",
        "/usr/local/bin/proxyip-scan",
    ):
        try:
            os.remove(f)
        except FileNotFoundError:
            pass
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree("/opt/proxyip-scanner", ignore_errors=True)
    shutil.rmtree("/opt/proxyip-scanner-src", ignore_errors=True)
    os._exit(0)


def main():
    agent_id = get_agent_id()
    local_ip = get_local_ip()
    has_v6 = check_has_v6()
    has_masscan = check_has_masscan()
    print(f"[*] ProxyIP Agent 启动: id={agent_id} name={NODE_NAME} v6={has_v6} masscan={has_masscan} master={MASTER_URL}", flush=True)
    append_log(f"[*] Agent 已上线 ({local_ip}, IPv6={'支持' if has_v6 else '不支持'}, masscan={'可用' if has_masscan else '受限'})")

    while True:
        try:
            resp = post_heartbeat(agent_id, local_ip, has_v6, has_masscan)
            cmd = resp.get("command")
            if cmd:
                ctype = cmd.get("type")
                if ctype == "start":
                    with STATE["lock"]:
                        if not STATE["running"]:
                            STATE["running"] = True
                            STATE["task_id"] = str(cmd.get("task_id", ""))
                            STATE["progress"] = 2
                            STATE["stage"] = "准备扫描..."
                            STATE["results"] = []
                            STATE["logs"] = ["[*] 收到主控扫描任务，正在启动..."]
                            threading.Thread(
                                target=run_scan_job,
                                args=(
                                    STATE["task_id"],
                                    str(cmd.get("targets", "")),
                                    str(cmd.get("ports", "1-65535")),
                                    int(cmd.get("rate", 10000)),
                                    int(cmd.get("concurrency", 150)),
                                ),
                                daemon=True,
                            ).start()
                elif ctype == "stop":
                    with STATE["lock"]:
                        if STATE["proc"]:
                            try:
                                os.killpg(STATE["proc"].pid, signal.SIGTERM)
                            except Exception:
                                STATE["proc"].terminate()
                            STATE["stage"] = "已停止"
                            STATE["logs"].append("[!] 收到主控停止指令")
                elif ctype == "update":
                    do_update(agent_id, local_ip, has_v6, has_masscan)
                elif ctype == "uninstall":
                    do_uninstall()
        except Exception as e:
            print(f"[!] 心跳异常: {e}", flush=True)

        time.sleep(0.8 if STATE["running"] else 1.5)


if __name__ == "__main__":
    main()
