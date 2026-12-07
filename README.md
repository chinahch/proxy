# ProxyIP Agent 集群调度扫描器

基于 `masscan` 高速全端口 SYN 探测（IPv4）+ 高并发 `asyncio` 全连接探测（IPv6）+ `ipv4.090227.xyz` TLS/HTTP 探针，采用 **Master 主控面板 + 反向 Agent 节点** 架构，支持多台服务器（含 NAT / 内网机器）自动平摊任务、实时汇总去重、面板直控更新与卸载。

## 核心特性

- **反向 Agent 架构（免开入站端口）**：被控节点由 `agent.py` 主动向主控拉取任务并上报心跳，NAT VPS / 内网机器无需开放端口即可接入。
- **一行命令接入新节点**：主控直接提供 `/join.sh` 与 `/raw/*`，新机器无需配置 GitHub 或手动部署，一条命令自动安装并上线。
- **智能平摊调度**：
  - **多 IP / 多目标**：按在线空闲 Agent 数量均匀分发。
  - **单个大网段（如 `/22`）**：自动拆分为多个小网段（如 `/24`）平摊给所有节点。
  - **少量 IP 扫全端口**：自动把 `1-65535` 端口拆段分摊给多台节点同时扫描。
  - **IPv6 能力感知**：自动识别支持 IPv6 的节点并优先分摊 IPv6 任务。
- **面板直控节点**：支持在 Web 面板直接对在线 Agent 执行 **禁用/启用**、**一键更新**、**一键远程卸载**。
- **全格式目标支持**：支持 IPv4、IPv4 CIDR、IPv6、IPv6 CIDR、`IPv4:Port`、`[IPv6]:Port` 以及无括号完整 `IPv6:Port`（如 `2606:4700:4407:4cf6:3e2a:23ed:2832:1bec:443`）。

---

## 一键部署主控面板（Debian / Ubuntu）

```bash
git clone https://github.com/chinahch/proxy.git
cd proxy
sudo bash install.sh
```

安装完成后：
- **集群主控面板**：浏览器访问 `http://<主控服务器IP>:8900`（本机已自动作为第一个 Agent 节点上线）
- **命令行单机工具**：`proxyip-scan --help`

---

## 接入更多检测节点（Worker Agent）

打开主控面板 `http://<主控服务器IP>:8900`，点击右上角 **「复制命令」**，在任意新 Linux VPS（root 下）粘贴执行即可：

```bash
curl -sSL "http://<主控服务器IP>:8900/join.sh?token=<你的集群Token>" | bash
```

如需自定义节点名称（例如 `香港节点1`）：

```bash
curl -sSL "http://<主控服务器IP>:8900/join.sh?token=<你的集群Token>" | bash -s -- 香港节点1
```

---

## 项目结构

| 文件 | 说明 |
| --- | --- |
| `master.py` | 集群主控调度面板（默认端口 `8900`），提供 Web UI、任务拆分、结果汇总与 `/join.sh` 分发 |
| `agent.py` | 节点守护进程，负责心跳上报、领取扫描任务、远程更新与自卸载 |
| `scan.py` | 核心扫描引擎（IPv4 `masscan` + IPv6 高并发探测 + `ipv4.090227.xyz` 校验） |
| `install.sh` | 主控端一键部署脚本（自动启动 Master 与本机 Agent） |
| `uninstall.sh` | 一键彻底卸载脚本（主控与各系统 Agent 节点通用） |
| `proxyip-master.service` | Master systemd 服务单元 |

---

## 卸载命令（主控 / Agent 节点通用）

即使主控面板服务器宕机无法从网页点击卸载，也可以直接在任意服务器上执行下面的一键卸载命令（兼容 Debian / Ubuntu / Alpine / CentOS）：

```bash
curl -sSL https://raw.githubusercontent.com/chinahch/proxy/main/uninstall.sh | sudo bash
```

如果本地已有仓库目录，也可以直接运行：

```bash
sudo bash uninstall.sh
```
