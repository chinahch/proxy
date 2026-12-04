# ProxyIP 全端口批量扫描器 (1–65535)

基于 `masscan` 高速全端口 SYN 探测 + Python `asyncio` TLS/HTTP 探针（参考 [Breeeezever/CheckProxyIP](https://github.com/Breeeezever/CheckProxyIP) 的 `ipv4.090227.xyz` 校验逻辑），支持对**单个 IP、多 IP、CIDR 网段**进行 `1–65535` 全端口 ProxyIP 扫描与有效性验证，提供 **CLI 命令行** 与 **Web 界面** 两种使用方式。

## 工作原理

1. **Stage 1（全端口高速发现）**：调用 `masscan` 扫描目标 `1-65535` 端口，快速筛选出所有开放 TCP 端口。
2. **Stage 2（ProxyIP 有效性校验）**：并发对开放端口发起 TLS 握手并请求 `ipv4.090227.xyz`，验证 `HTTP 200` 及有效出口 JSON，过滤掉普通开放端口与失效代理，输出有效 `IP:Port`、延迟、出口 IP 与地区/ASN。

## 一键部署（Debian / Ubuntu）

```bash
git clone https://github.com/chinahch/proxy.git
cd proxy
sudo bash install.sh
```

安装完成后：
- **Web 界面**：浏览器访问 `http://<服务器IP>:8899`
- **命令行工具**：`proxyip-scan`（已链接至 `/usr/local/bin/proxyip-scan`）

## 使用方法

### 1. 命令行 (`proxyip-scan`)

```bash
# 扫描单个 IP 的全部 65535 端口
proxyip-scan 1.2.3.4

# 扫描多个 IP 或 CIDR 网段的全部 65535 端口
proxyip-scan 1.2.3.4 5.6.7.8
proxyip-scan 1.2.3.0/24

# 从文件批量读取（每行一个 IP / CIDR / IP:Port），自定义速率、并发与超时
proxyip-scan -f ips.txt -r 20000 -c 200 -t 6 -o valid.txt
```

默认输出文件：
- `/opt/proxyip-scanner/results/latest_valid.txt`（纯净 `IP:Port` 列表）
- `/opt/proxyip-scanner/results/latest_valid.json`（含延迟、出口 IP、地区/ASN 详情）

### 2. Web 界面 (`8899` 端口)

- 支持输入单 IP、多行 IP 列表或 CIDR 网段
- 可自定义端口范围（默认 `1-65535`）、`masscan` 发包速率（默认 `10000 pps`）和验证并发（默认 `150`）
- 实时查看扫描日志与有效结果表格，支持一键复制全部 `IP:Port`

## 注意事项

- 请根据服务器配置与机房策略合理设置 `--rate`（1 核 VPS 建议 `10000–20000 pps`）。
- 同一时间请勿在 Web 界面与命令行同时运行多个高并发全端口扫描任务。
