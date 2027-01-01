# Edgeweir Node

简体中文 | [English](README.en.md)

[![CI](https://github.com/marvinli001/edgeweir-node/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/marvinli001/edgeweir-node/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)

[![加入 Telegram 交流群](.github/assets/telegram-zh.svg)](https://t.me/darkfiber_labs)

[Edgeweir](https://github.com/marvinli001/edgeweir) 边缘节点：Go agent `edgeweir-node` 与 OpenResty（Lua）数据面。OpenResty 为自建的 edgeweir-openresty：从固定并校验过的源码构建，带 Brotli、Zstandard 与可选的 ModSecurity、OWASP CRS。

## 功能

| 领域 | 能力 |
| --- | --- |
| HTTPS 与协议 | SNI HTTPS、HTTP/2、HTTP/3、TLS 策略、HSTS、证书热轮换；每个网站至多 4 张证书（ECDSA 与 RSA 按客户端的 ClientHello 选择）、访客客户端证书（mTLS）、TLS 会话复用（会话缓存与集群的票据密钥，按网站隔离），从不接受 early data |
| 压缩 | gzip、Brotli、Zstandard；按 `Accept-Encoding` 的 q 值为每个响应选一种（同 q 值 zstd > br > gzip，压缩规则可限定并排序），缓存只存一份未压缩对象 |
| 访问策略 | IP / GeoIP 名单、分阶段规则（表达式函数、动态重定向与改写、查询串编辑、批量重定向、Origin 规则与源站组、按请求覆盖站点设置、压缩规则）、WAF（封禁、自定义应答、断开连接、跳过后续检查，可按表单、multipart 与 JSON 字段判断）、限速（超额可封禁）、请求 / 响应变换，均热更新；秒级动态封禁与灰名单（挑战或限速），平台封禁与每 IP 连接数 / 新建速率限制可经 nftables 在内核执行 |
| OWASP CRS | 按站点的托管规则（ModSecurity v3 + CRS 4.29.0）：仅检测 / 拦截（规则可按请求切换或关闭）、paranoia level、异常分数阈值、排除规则（整站或按路径，可只排除某些参数、Cookie、请求头）、请求体检查上限；缓存命中同样检查，未启用的站点不经过 ModSecurity |
| API 安全 | 被动端点发现、OpenAPI 请求校验、静态公钥 JWT、HTTP GraphQL AST 限制；观察 / 执行与单项例外；JWT 范围绕过缓存 |
| 挑战与 CC 防护 | 四级挑战（Cookie 跳转、JS、工作量证明、交互验证），支持内置图片、滑块拼合、文字顺序点选、图片旋转、托管挑战与第三方验证，签名通行凭证、网站自定义挑战页文案、连续答错封禁、已验证的搜索引擎爬虫免挑战、节点本地分级 CC、按需采集的 [JA3](ARCHITECTURE.md#ja3) 和 JA4 指纹 |
| 缓存与回源 | `Host` 路由、`proxy_cache`、表达式条件的缓存规则与浏览器 TTL、源站池负载均衡、HTTP/2 回源与端到端 gRPC、被动与主动健康检查、会话保持（签名 cookie）、清缓存（URL、前缀、Host、站点、Cache-Tag）、预热（URL 与 sitemap，桌面与移动变体，HTTP 与 HTTPS） |
| 流式传输 | `stream-policies-v1`，按绑定域名、有效路径和方法匹配，分别控制上传和响应缓冲，两跳代理支持 SSE 与 AI 生成 |
| 四层转发 | TCP / UDP 端口段、权重、备用源站、被动健康检查、连接和空闲超时、TLS 卸载、PROXY v1/v2、IP 名单和每节点上限 |
| 四层来源控制 | 同一应用所有端口按可信 IP 共用连接和新建额度。地区名单区分未知地址与查库失败。增强策略下接收 PROXY 需设置可信 CIDR |
| 四层带宽与中继 | TCP 共享限速通过 stream Lua 施加背压，UDP 在本机按整报限额。节点证书认证单跳 TLS / QUIC DATAGRAM，后者单报上限 1150 B。节点按协议单独声明能力，使用前核对集群能力和应用回执 |
| 错误页 | 403 / 429 / 502 / 503 / 504 使用站点模板或内置页（中英文），可拦截源站错误；未知、停用站点的平台页；`X-Request-Id` |
| 统计与日志 | 按站点与四层应用按分钟统计（持久化、按序号续传）、Top URL / IP，国家、运营商（ASN）、来源域名、浏览器 / 操作系统 / 设备、HTTP 与 TLS 版本、拦截原因与挑战的有界维度；采样访问日志（默认关闭，带 UA、Referer、协议、国家、回源与拦截原因，可选查询串、请求头与直连对端地址，被拦截的请求可不受采样率限制地记录）；`edgeweir-node accesslog` 在节点上实时查看请求 |
| 探针与主机指标 | 区域探针 `edgeweir-node probe`（不带 OpenResty）与节点兼任探针：按控制台给出的目标做 TCP、HTTP、HTTPS 探测，上报延迟与丢包；边缘监听的健康端点 `/.edgeweir/health`；心跳携带 CPU、负载、内存、出口带宽与活动连接数 |
| GeoIP | 本地 MMDB 查询；正式发布的镜像和安装包内置 IPinfo Lite（国家、ASN） |
| 配置可靠性 | 校验后应用、激活失败回退、last-known-good（LKG）持久化；控制台不可达时按 LKG 服务 |
| 签名升级 | `supervise` 监督进程、本机固定发布源与信任锚、节点组试运行、失败自动回滚 |

## 分层路径测量

`tier-path-v1` 通过心跳接收 90 秒有效的有向探测目标。每 30 秒最多三个上层、总计 64 个目标，并发上限 8。上层使用分层 mTLS 端口的 TCP 建连时间，源站限当前配置中的测量目标并执行回源地址检查。具备服务证书的分层节点保留该监听端口，只有计划授权的下层可以取内容。

心跳携带最近五分钟的 RTT 样本、抖动及探测失败率。超时不计算 RTT。访问日志的 `tier` 记录实际回答的上层与缓存状态，全部失败后记录 `origin`，本地缓存命中留空。断联后停止新增探测，继续使用上次应用的计划。

## 架构

| 组件 | 职责 |
| --- | --- |
| `edgeweir-node` agent | 注册、mTLS 通道（`WatchConfig` 推送，`GetConfig` 约 30 秒轮询兜底）、配置校验与应用、任务、心跳（含主机指标）与统计上报、签名升级；控制台要求时兼任探针 |
| `edgeweir-node probe` | 区域探针：探测各节点的调度地址，经 mTLS 上报（`ProbeService`） |
| OpenResty 数据面 | 路由、缓存、回源、策略执行、四层转发（stream）；经本地 unix socket 接收站点、源站、证书、规则与四层应用的热更新 |
| [edgeweir](https://github.com/marvinli001/edgeweir) 控制台 | 控制面：内部 CA、节点通道（默认 `:8443`）、`NodeConfig` 编译与下发 |

- 契约：`edgeweir/proto` 中的 protobuf（`edgeweir.node.v1.NodeService`、`ProbeService`、`NodeConfig`），以 buf 从 git tag `proto/v1.13.0` 生成。
- 结构性变更（监听、缓存 zone、resolver、站点集合、HTTPS 站点的域名、协议与压缩设置、OWASP CRS 的加载与排除规则、四层应用的端口、协议与 PROXY protocol 设置）重新渲染 `nginx.conf`，经 `openresty -t` 后 reload，已有连接由旧 worker 服务到结束；其余变更热更新，不 reload。

| 数据面行为 | 响应 |
| --- | --- |
| 缓存状态 | `X-Cache: MISS` / `HIT` / `BYPASS` |
| 未知域名 | `404` 平台页或内置页，`X-Edgeweir-Error: unknown-host` |
| 停用站点的域名 | `503` 平台页或内置页，`X-Edgeweir-Error: site-disabled` |
| 请求 ID | `X-Request-Id`：客户端的合法值或节点生成，错误页与采样日志使用同一个 |
| `Cache-Tag` | 默认不转发给客户端（站点可保留），节点按它索引缓存对象 |
| 回源环路 | 回源请求携带 `CDN-Loop`，环路返回 `508` |
| 源站地址 | 拒绝特殊地址段（回环、链路本地 / 云元数据、私网等），平台放行的除外 |
| CRS 拦截 | `403` 错误页，`X-Edgeweir-Error: waf-blocked` |
| 压缩 | `Content-Encoding: zstd` / `br` / `gzip`，`Vary: Accept-Encoding` |
| 四层连接被拒绝 | 名单或连接上限拒绝时不转发任何数据：TCP 连接被关闭，UDP 数据报被丢弃 |
| 健康端点 | 任意 Host 的 `GET /.edgeweir/health` 在站点逻辑之前返回 `200 ok`（不缓存、不计入统计与日志）；TLS 对 SNI `health.edgeweir.invalid` 或无 SNI 使用节点自签名的健康证书，这样的连接只能访问健康端点（其他请求 `421`） |

详见 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 安装

### 控制台安装命令（推荐）

控制台为每个节点生成安装命令。`install.sh` 校验发布物 SHA-256 与 cosign 签名后安装 `edgeweir-openresty`、`edgeweir-openresty-modsecurity` 与 `edgeweir-node`，以固定 CA 指纹注册并启动服务；一次性 token 经 `EDGEWEIR_TOKEN` 传递。`--allow-unsigned` 仅用于开发：跳过签名校验，保留 SHA-256 校验。

### 无人值守安装（SSH）

控制台经 SSH 运行 `install.sh` 时没有终端：`edgeweir-node enroll` 不交互，日志只写标准错误，并在标准输出写且只写一行结果（`-h` 除外），供调用方解析：

```text
EDGEWEIR_RESULT {"v":1,"step":"enroll","status":"enrolled","exit":0,"retry":false,"node_id":"…","node_name":"…","cluster_id":"…","not_after":"2027-01-02T03:04:05Z"}
```

前缀之后是同一行的 JSON；未知字段应忽略，`message` 是英文说明，按 `status` 判断。`retry` 表示原样重试（同一个 token）可能成功。

| 退出码 | `status` | 含义 | `retry` |
| --- | --- | --- | --- |
| 0 | `enrolled` | 已注册，身份已保存 | |
| 0 | `already_enrolled` | 带 `--if-not-enrolled`：已用同一控制台注册（带 `node_id`） | |
| 1 | `error` | 其他错误；被 SIGINT/SIGTERM 中断时 `retry` 为真 | |
| 2 | `usage` | 参数错误，缺少地址、token 或指纹 | 否 |
| 10 | `already_enrolled` | 已注册（带 `node_id`），未给 `--force` 或 `--if-not-enrolled` | 否 |
| 11 | `enrolled_elsewhere` | 带 `--if-not-enrolled`：身份属于固定了另一个 CA 的控制台（带 `node_id`、`ca_sha256`） | 否 |
| 12 | `token_rejected` | 控制台拒绝 token（不存在、过期或已用） | 否 |
| 13 | `unreachable` | 连不上控制台（DNS、连接、超时、TLS），或控制台答 Unavailable | 是 |
| 14 | `ca_mismatch` | 对端不是 `--ca-sha256` 的控制台（代理或 CDN 终止了 TLS、地址错误、证书不含该主机名）；token 未发出 | 否 |
| 15 | `state_dir` | 状态目录无法创建或写入，身份保存失败 | 否 |
| 16 | `busy` | 另一个 `enroll` 正在使用该状态目录（`retry` 为真）；或 `--force` 时 agent 在运行 | 视情况 |
| 17 | `console_error` | 控制台答了其他错误或无法使用的应答；内部错误时 `retry` 为真 | 视情况 |

重复执行与中断：

- 同一状态目录同时只有一个 `enroll`（`enroll.lock`）：批量安装重试时，前一次尚未结束的注册不会和新一次各用一个 token。
- 密钥在发出 token 前写入 `enroll.key`（0600），直到某次注册成功（成为 `node.key`）之前每次重试都用它。控制台已签发证书但应答丢失（SSH 断开、超时）时，重试发送的是同一个公钥，控制台据此可以返回已建的节点而不是再建一个。
- SSH 会话断开（标准输出/错误的管道关闭、SIGHUP）不会中止进行中的注册：证书可能已经签发，身份仍会保存；SIGINT、SIGTERM 仍会中止。
- 已注册的主机：`--if-not-enrolled` 成功并给出节点 ID，属于其他控制台时失败（11），不会悄悄换身份；`--force` 才重新注册。

### 无需 SSH 的运维

安装后控制台只经节点通道管理节点，SSH 凭据不保存：

| 操作 | 方式 |
| --- | --- |
| 升级 | 控制台的升级任务（`supervise` 下载、验签、试运行、失败回滚） |
| 更换控制台地址 | 节点自动跟随控制台给出的地址（[控制台地址](#控制台地址)） |
| 证书续期 | 到期前自动续期 |
| 收集日志 | 警告与事件持续上报；控制台按需拉取最近的全部级别日志（`--debug-log-buffer`） |
| 重启、重载 | 不需要：配置变化时重载 OpenResty，进程异常退出由监督进程与 systemd 重启 |
| 下线 | 控制台的下线任务（`decommission-v1`）：节点回报后停止服务，删除身份、配置与缓存，此后（重启后也是）不再启动，直到重新注册；软件包保留 |
| 仍需 SSH | 密钥丢失或证书在离线期间过期后的重新注册、修改本机参数（`/etc/default/edgeweir-node`、内核封禁的 drop-in）、卸载软件包 |

edgeweir-openresty 1.31.1.1-8 保留 NGINX 的 HTTP/2 修复（CVE-2026-123007、CVE-2026-123633）和 HTTP/3 修复（CVE-2026-121810），并配套 libmodsecurity 3.0.19 与 ModSecurity-nginx 1.0.6。逐个节点摘流，更新两个配套系统包并重启 `edgeweir-node` 服务，或用对应镜像重建容器。`edgeweir-node healthcheck`、WAF 放行与阻断、缓存及已启用协议的站点探测通过后再恢复流量。控制台自升级只更新 agent 和 Lua，原生包版本要求可用 `edgeweir-node version --runtime-requirements` 查看。[原生升级说明](packaging/openresty/UPGRADING.md)列出行为变化和回滚要求。

### deb / rpm

系统要求：glibc 2.34 及以上（RHEL / Rocky / AlmaLinux 9、Debian 12、Ubuntu 22.04 及更新版本），amd64 或 arm64。OpenResty 由 agent 以子进程运行；若装有 OpenResty 官方包，停用其服务（`sudo systemctl disable --now openresty`）。

发布物：`edgeweir-node_<版本>_<架构>.deb`（`amd64`、`arm64`）、`edgeweir-node-<版本>-1.<架构>.rpm`（`x86_64`、`aarch64`）、`edgeweir-openresty_1.31.1.1-8_<架构>.deb` / `edgeweir-openresty-1.31.1.1-8.<架构>.rpm`、同名的 `edgeweir-openresty-modsecurity` 包、`checksums.txt*`。安装前[验证发布物](#验证发布物)。

```sh
sudo apt install ./edgeweir-openresty_1.31.1.1-8_amd64.deb ./edgeweir-openresty-modsecurity_1.31.1.1-8_amd64.deb \
  ./edgeweir-node_<版本>_amd64.deb
# 或 sudo dnf install ./edgeweir-openresty-1.31.1.1-8.x86_64.rpm ./edgeweir-openresty-modsecurity-1.31.1.1-8.x86_64.rpm \
#      ./edgeweir-node-<版本>-1.x86_64.rpm
sudo install -m 0600 /dev/stdin /root/edgeweir-token <<< '<token>'
sudo edgeweir-node enroll --server https://console.example.com:8443 --token-file /root/edgeweir-token --ca-sha256 <sha256>
sudo rm /root/edgeweir-token
sudo systemctl enable --now edgeweir-node
```

安装包内容：`edgeweir-node` 为 `/usr/bin/edgeweir-node`、`/usr/share/edgeweir-node/lua`、systemd unit、`/etc/default/edgeweir-node`，创建非特权用户 `edgeweir` 及状态目录、缓存目录；`edgeweir-openresty` 为 `/usr/lib/edgeweir-openresty`（OpenResty、LuaJIT、Brotli、Zstandard）；`edgeweir-openresty-modsecurity`（可选）为 ModSecurity 模块与 `/usr/share/edgeweir-openresty/crs`，没有它时站点不能在该节点启用 OWASP CRS。第三方组件的许可证见 `/usr/share/doc/edgeweir-openresty/NOTICE`。

### Docker

```sh
docker run -d --name edgeweir-node -p 80:80 \
  -v edgeweir-node:/var/lib/edgeweir-node \
  ghcr.io/marvinli001/edgeweir-node:<版本>
read -rs EDGEWEIR_TOKEN && export EDGEWEIR_TOKEN
docker exec -e EDGEWEIR_TOKEN edgeweir-node edgeweir-node enroll \
  --server https://console.example.com:8443 --ca-sha256 <sha256>
```

容器以 uid 10001 运行；注册前所有域名返回 `404 unknown-host`。身份与 LKG 配置保存在 `/var/lib/edgeweir-node` 卷。四层应用使用集群端口池里的端口：容器需发布这些端口（如 `-p 9000:9000 -p 9000:9000/udp`）或使用 host 网络，主机防火墙同样放行端口池。

### 区域探针

探针从所在区域探测各节点，不带 OpenResty，不监听端口。在控制台创建探针得到一次性 token，首次启动时注册（私钥在本机生成，0600），之后只用保存的身份。

容器（节点镜像，入口改为 `probe`）：

```yaml
services:
  probe:
    image: ghcr.io/marvinli001/edgeweir-node:<版本>
    entrypoint: ["/usr/local/bin/edgeweir-node", "probe"]
    environment:
      EDGEWEIR_STATE_DIR: /var/lib/edgeweir-probe
      EDGEWEIR_SERVER: https://console.example.com:8443
      EDGEWEIR_CA_SHA256: <sha256>
      EDGEWEIR_TOKEN: <探针 token>   # 只在首次启动时使用
    volumes:
      - probe-state:/var/lib/edgeweir-probe
    healthcheck:
      disable: true
    restart: unless-stopped
volumes:
  probe-state:
```

systemd（deb / rpm 已包含 `edgeweir-probe.service`，默认不启用）：

```sh
sudo tee /etc/default/edgeweir-probe >/dev/null <<'CONF'
EDGEWEIR_SERVER=https://console.example.com:8443
EDGEWEIR_CA_SHA256=<sha256>
EDGEWEIR_TOKEN=<探针 token>
CONF
sudo chmod 600 /etc/default/edgeweir-probe
sudo systemctl enable --now edgeweir-probe
```

节点也可以兼任探针：控制台为节点开启后，agent 以节点身份运行同样的探测，不探测自己。

### 内核封禁

平台封禁经 nftables 丢包，需要 `nftables` 与 `CAP_NET_ADMIN`；默认不授予，封禁在 L7 执行（`403`）。

- systemd：添加 `/etc/systemd/system/edgeweir-node.service.d/kernel-ban.conf`，执行 `sudo systemctl daemon-reload && sudo systemctl restart edgeweir-node`。

  ```ini
  [Service]
  AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
  CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
  ```

- Docker：以 `docker build --build-arg NFT_CAPABILITY=true` 构建镜像，以 `--cap-add NET_ADMIN` 启动容器。

### 公网 IPv4

AWS EC2／Lightsail 的公网 IPv4 可能不在本机网卡上。节点识别 AWS 主机后，通过本机 IMDSv2 在后台发现自己的 NAT 公网 IPv4，每五分钟刷新并随心跳上报；禁用代理和重定向，不调用外部查 IP 服务，也不需要 AWS API 密钥。临时查询失败不阻塞心跳，旧值最多保留十五分钟；明确没有映射时清除。元数据被关闭、容器无法访问 IMDSv2 或主机类型未识别时，仍上报网卡地址，可在控制台显式配置调度地址。该地址必须是节点自己的入站地址，不能使用共享出口。节点地图的离线位置数据见 [公网 IP 与地图](https://github.com/marvinli001/edgeweir/blob/master/docs/deploy/networking.md#节点公网-ip-与地图)。

### GeoIP

| 数据库 | 来源 | 参数 |
| --- | --- | --- |
| IPinfo Lite（国家、ASN） | 镜像、deb 和 rpm 将数据库安装到 `/usr/share/edgeweir-node/geoip/ipinfo_lite.mmdb`（构建时下载，同目录 `NOTICE` 记录下载时间与 sha256）。手动安装 tar.gz 时，把 `geoip/` 内两个文件一并复制到该目录 | `--geoip-ipinfo` |
| City（一级行政区） | 自行提供 | `--geoip-city` |
| ASN | 自行提供 | `--geoip-asn` |

查询在本地完成，运行时不下载，不向第三方发送客户端 IP。默认 `auto` 下，在线升级会将 IPinfo Lite 和 NOTICE 与程序一起切换，回滚时恢复原版本的数据。升级包不含数据库时使用系统安装目录。显式指定的路径或 `off` 保持不变。

在线升级不替换监督进程。使用 v1.10.0 或更早版本的监督进程时，需先更新宿主机安装包或容器镜像并重启服务，才能让后续在线升级携带数据库。

### WebSocket 入口

控制台只能经 HTTPS 访问时（如 Render），节点经控制台 Web 端口上的 WebSocket 入口连接节点通道：`--server wss://console.example.com`；明文 HTTP 的控制台为 `ws://`。

| 项目 | 说明 |
| --- | --- |
| 入口 | `<地址>/node-channel`，WebSocket 子协议 `edgeweir-node-channel`；地址不带路径 |
| TLS | 节点通道的 TLS 在 WebSocket 内运行，由控制台终结；CA 指纹固定与 mTLS 与 `https://` 地址相同。`wss://` 地址本身的证书按系统根证书校验 |
| 代理 | WebSocket 握手遵循 `HTTPS_PROXY`、`HTTP_PROXY`、`NO_PROXY` |
| 版本 | 0.2.0 起 |

### 控制台地址

节点与探针按 `identity.json`（`probe.json`）中的地址连接控制台，并跟随控制台给出的节点通道地址（能力 `channel-follow-v1`，1.2.0 起）：

| 项目 | 说明 |
| --- | --- |
| 下发 | 每次心跳（探针每轮获取目标）的应答带控制台当前的地址，只认最新的一个；只经已认证的 mTLS 通道下发 |
| 检查 | 地址与在用的不同时，先用固定的 CA 与自己的客户端证书调用 `CheckChannel`（探针 `CheckProbeChannel`），核对控制台认出的是本节点；通过后原子改写 `identity.json`，原地址留作备用地址，不重启、不重新注册 |
| 失败 | 留在原地址，心跳上报原因（`unreachable`、`websocket_refused`、`tls_untrusted`、`rejected`、`wrong_identity`、`invalid_address`），1、5、15、60 分钟后重试 |
| 回退 | 在用地址连续 3 分钟没有成功的调用时检查备用地址，通过后暂时改用，每 5 分钟试回；备用地址不写入文件，重启后先连 `server_url` |
| 限制 | 只接受 `https://`、`wss://`、`ws://`，不带账号、路径或查询；信任的始终是注册时固定的 CA，地址只决定连哪台主机、校验哪个名称；连接新主机前先把它加入 nftables 放行名单 |
| 失联恢复 | `edgeweir-node set-server`，见 [命令行](#命令行) |

## 版本

| 项目 | 规则 |
| --- | --- |
| 发布 | [GitHub Releases](https://github.com/marvinli001/edgeweir-node/releases)：语义化版本 `vX.Y.Z`，签名的 checksums、SBOM 与构建来源证明；镜像 `ghcr.io/marvinli001/edgeweir-node:X.Y.Z` 与 `X.Y`。安装命令默认取最新发布，`--version` 指定版本 |
| 补丁版本 | 修复，没有新能力 |
| 次版本 | 新能力名（`*-vN`）、新命令、新的可选配置 |
| 主版本 | 去掉能力或 proto 字段、state 目录或 `identity.json` 不兼容、提高安装要求（glibc 下限、发行版）、需要重新注册 |
| 与控制台 | 控制台按节点上报的能力下发配置，不比较版本号；`stable` 控制台支持 1.x 的全部次版本，0.x 节点只能使用其上报的能力 |
| proto | 1.x 的线格式只做兼容的新增；不兼容的改动需要 proto v2 与节点 2.0.0 |

## 命令行

```text
EDGEWEIR_TOKEN=TOKEN edgeweir-node enroll --server URL --ca-sha256 HEX [--server-name NAME] [--state-dir DIR] [--lua-dir DIR] [--force | --if-not-enrolled]
edgeweir-node enroll --server URL --token-file PATH --ca-sha256 HEX ...
edgeweir-node run [--manage-nginx] [--state-dir DIR] [--nginx-bin BIN] [--nginx-prefix DIR]
                  [--lua-dir DIR] [--cache-dir DIR] [--control-socket PATH] [--default-port 80]
                  [--trusted-ca FILE] [--purge-dict-mb 32] [--purge-markers-per-site 1000]
                  [--prefetch-budget 4m] [--edge-socket PATH] [--ban-capacity 100000] [--kernel-bans auto] ...
edgeweir-node supervise --manage-nginx ...            # 参数同 run；systemd unit 与容器镜像入口
EDGEWEIR_TOKEN=TOKEN edgeweir-node probe --server URL --ca-sha256 HEX [--server-name NAME] [--state-dir DIR]
edgeweir-node probe [--state-dir DIR]                 # 已注册的探针
edgeweir-node set-server --server URL [--server-name NAME] [--probe] [--state-dir DIR]   # 检查后更换控制台地址
edgeweir-node healthcheck [--control-socket PATH]
edgeweir-node bans [--control-socket PATH] [--list]   # 封禁状态（JSON）；--list 列出最多 1000 条
edgeweir-node security [--control-socket PATH]        # 挑战密钥、验证码池、各站点 CC 级别（JSON）
edgeweir-node accesslog [--site ID] [--json] [--socket PATH]   # 实时查看本节点的请求，Ctrl-C 结束
edgeweir-node diagnose [--state-dir DIR] [--control-socket PATH] [--diag-socket PATH] [--json]   # 逐项检查本节点
edgeweir-node pprof PROFILE [--seconds 30] [--output FILE] [--diag-socket PATH]   # 运行中 agent 的 Go profile
edgeweir-node version
```

- 参数均可由环境变量 `EDGEWEIR_<参数名>` 设置（如 `--state-dir` → `EDGEWEIR_STATE_DIR`），命令行优先。
- `run` 在注册完成前每 2 秒检查状态目录，可先于 `enroll` 启动。
- `supervise` 在 `run` 之上提供签名升级、试运行与回滚，并由它运行 OpenResty：升级或重启 agent 进程不重启 OpenResty。升级任务不能安装比当前更旧的版本（`--upgrade-allow-downgrade` 放行）。
- `probe` 运行区域探针：首次运行用一次性探针 token 注册（控制台不可达时退避重试），已注册后忽略 token；缺少注册参数时退出码 2。
- `set-server` 更换已注册节点（`--probe`：探针）的控制台节点通道地址，用于旧地址先下线、节点失联的情况：先用节点自己的身份（固定的 CA 与客户端证书）向新地址做一次 mTLS 调用，通过后才原子改写 `identity.json`（`probe.json`），原地址留作备用地址，身份与证书不变；检查失败时退出码 1，不改任何文件。运行中的 agent 几秒内改用新地址。平时节点自动跟随控制台给出的地址，不需要它（见 [控制台地址](#控制台地址)）。
- `accesslog` 每 250 毫秒读取数据面的实时查看（控制 socket，权限同 `bans`、`security`；`--socket` 是 `--control-socket` 的简写），每行一个请求：时间（UTC，毫秒）、客户端 IP、方法、Host、路径（空格写作 `%20`）、状态码、发送字节、耗时、缓存状态（没有时为 `-`），有拦截原因时追加 `blocked=<原因>`；`--json` 输出 JSON Lines（含 UA、Referer、协议、国家、ASN、回源、拦截规则等字段）。不受采样率限制，只在有人查看时采集（停止查看 5 秒后数据面不再记录）；不带 `--site` 时也包括未知域名的请求。过期或超出速率（每节点每秒 2000 条；这部分按整个节点计，带 `--site` 时也是）而缺失的请求在标准错误输出计数。查询串、请求头与对端地址只进入开启了它们的网站的采样日志，不在这里显示。
- `diagnose` 逐项检查并各输出一行（`ok`、`warn`、`fail`、`skip`）：身份、节点证书有效期、控制台（用节点身份向当前地址做一次 mTLS 调用）、时钟（再调用一次，以控制台时间与往返中点之差计算偏差：1 秒起 `warn`，30 秒起 `fail`）、运行中的 agent（诊断 socket：版本、最近一次心跳与错误）、配置（已应用与控制台最新的 revision、应用失败的原因、无法加载的证书）、数据面（控制 socket）。有 `fail` 时退出码 1；`--json` 输出各项结果与 agent 的完整状态。读取状态目录与两个 socket，需要 root 或 agent 的用户（`sudo -u edgeweir`）。
- `pprof` 从诊断 socket 取运行中 agent 的 Go profile：`profile`（CPU，`--seconds` 秒，最多 120）、`trace`、`heap`、`allocs`、`goroutine`、`block`、`mutex`、`threadcreate`，写入 `--output` 或重定向的标准输出，用 `go tool pprof` / `go tool trace` 查看。诊断 socket（`--diag-socket`，默认 `/run/edgeweir-node/diag.sock`）只是 agent 用户可读写（0600）的 unix socket，不监听 TCP；设为空时关闭，`diagnose` 的 agent 与配置两项随之失败。

| `enroll` 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--server` | 必填 | 控制台节点通道地址：节点通道端口 `https://console.example.com:8443`，或控制台 Web 端口上的 WebSocket 入口 `wss://console.example.com`（明文 HTTP 的控制台为 `ws://`），见下方 [WebSocket 入口](#websocket-入口) |
| `--ca-sha256` | 必填 | 控制台内部 CA 证书（DER）的 SHA-256，十六进制 |
| `--token-file` | 无 | 一次性 token 文件（忽略首尾空白） |
| `--token` | 无 | 一次性 token；出现在进程列表中，优先用 `EDGEWEIR_TOKEN` 或 `--token-file` |
| `--server-name` | `--server` 的主机名 | 校验的 TLS 服务器名 |
| `--lua-dir` | `/usr/share/edgeweir-node/lua` | `edgeweir/*.lua` 所在目录 |
| `--state-dir` | `/var/lib/edgeweir-node` | 状态目录 |
| `--force` | 关 | 替换已有身份（重新注册）；`run` 运行时拒绝，先停止节点（如 `systemctl stop edgeweir-node`） |
| `--if-not-enrolled` | 关 | 已用 `--ca-sha256` 的控制台注册时直接成功（不需要 token，不发请求）；身份属于其他控制台时退出码 11。与 `--force` 互斥 |
| `--timeout` | `30s` | 注册 RPC 超时 |
| `--log-level` | `info` | `debug`、`info`、`warn`、`error` |
| `--log-format` | `text` | `text`、`json` |

| `probe` 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--server` | 无（首次运行必填） | 控制台节点通道地址，格式同 `enroll` |
| `--ca-sha256` | 无（首次运行必填） | 控制台内部 CA 证书（DER）的 SHA-256，十六进制 |
| `--token-file` | 无 | 一次性探针 token 文件（首次运行） |
| `--token` | 无 | 一次性探针 token（首次运行）；出现在进程列表中，优先用 `EDGEWEIR_TOKEN` 或 `--token-file` |
| `--server-name` | `--server` 的主机名 | 校验的 TLS 服务器名 |
| `--state-dir` | `/var/lib/edgeweir-probe` | 探针身份目录，与节点的分开 |
| `--timeout` | `30s` | 每个控制台 RPC 的超时 |
| `--log-level` | `info` | `debug`、`info`、`warn`、`error` |
| `--log-format` | `text` | `text`、`json` |

| `set-server` 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--server` | 必填 | 新的控制台节点通道地址，格式同 `enroll`，不带路径 |
| `--server-name` | `--server` 的主机名 | 校验的 TLS 服务器名 |
| `--probe` | 关 | 更换探针的地址 |
| `--state-dir` | `/var/lib/edgeweir-node`（`--probe`：`/var/lib/edgeweir-probe`） | 身份所在的状态目录 |
| `--timeout` | `30s` | 检查的超时 |

有效内存取物理内存与 cgroup v2 内存上限的较小值，不计 Swap。低于 1 GiB 时默认使用 1 个 nginx worker，图片和 Markdown 各 1 个转换进程，预算分别为 96 MiB 和 64 MiB。结构性重载最小间隔从 2 秒增至 30 秒。命令行参数优先于环境变量，两者均可覆盖对应默认值。

| `run` 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--manage-nginx` | 关 | 以受监管子进程运行 OpenResty（容器与 systemd unit 开启） |
| `--state-dir` | `/var/lib/edgeweir-node` | 状态目录（身份、LKG 配置） |
| `--nginx-bin` | `/usr/lib/edgeweir-openresty/nginx/sbin/nginx`（已安装时），否则 `PATH` 中的 `openresty` | OpenResty 可执行文件 |
| `--nginx-prefix` | `<state-dir>/nginx` | nginx prefix 目录 |
| `--nginx-user` | 无 | agent 以 root 运行时的 nginx worker 用户 |
| `--lua-dir` | `/usr/share/edgeweir-node/lua` | `edgeweir/*.lua` 所在目录 |
| `--cache-dir` | `/var/cache/edgeweir-node` | 缓存 zone 上级目录 |
| `--control-socket` | `/run/edgeweir-node/control.sock` | 数据面控制 API socket |
| `--diag-socket` | `/run/edgeweir-node/diag.sock` | 诊断 socket（0600）：`diagnose` 读取 agent 状态，`pprof` 读取 Go profile；空值关闭 |
| `--origin-socket` | `/run/edgeweir-node/origin.sock` | 内部回源层 socket；以 HTTP/2 回源与 gRPC 的回源层在同目录（`origin-h2.sock`、`origin-grpc.sock` 及其 `origin-noverify-*` 版本） |
| `--origin-socket-noverify` | 回源 socket 同目录的 `origin-noverify.sock` | 不校验 TLS 的回源层 socket |
| `--edge-socket` | 控制 socket 同目录的 `edge.sock` | 预热专用的本地边缘监听（同目录的 `edge-tls.sock` 是其 TLS 版本，有 HTTPS 监听时启用）；不受封禁、CC、挑战与拒绝规则影响，不计入统计 |
| `--l4-socket` | 控制 socket 同目录的 `l4.sock` | stream 子系统的控制中继；控制 API 把四层应用的请求转给它 |
| `--trusted-ca` | 系统 CA bundle | HTTPS 源站证书的校验 CA（回源与主动健康检查） |
| `--resolv-conf` | `/etc/resolv.conf` | nginx resolver 来源 |
| `--resolver` | 无 | resolver 地址，逗号分隔；优先于 `--resolv-conf` |
| `--resolver-ipv6` | `auto` | 解析源站 AAAA：`auto`（本机有全局 IPv6 地址时）、`on`、`off` |
| `--listen-ipv6` | `auto` | 监听 IPv6：`auto`（本机可绑定 IPv6 时）、`on`、`off` |
| `--default-port` | `80` | 收到配置前的 HTTP 端口 |
| `--worker-processes` | `auto` | nginx `worker_processes` |
| `--geoip-ipinfo` | `auto` | IPinfo Lite MMDB：`auto`（存在内置库时使用）、`off`、文件路径 |
| `--geoip-city` | 空 | City MMDB 路径 |
| `--geoip-asn` | 空 | ASN MMDB 路径 |
| `--cosign-bin` | `cosign` | supervise 模式的签名验证程序 |
| `--upgrade-source` | 官方 GitHub Release 下载地址 | 发布镜像地址，升级任务不可修改 |
| `--upgrade-public-key` | 空 | 发布公钥；为空时固定官方 GitHub OIDC 身份 |
| `--upgrade-allow-http` | `false` | 允许明文 HTTP 发布镜像（本地测试、隔离网络） |
| `--upgrade-allow-downgrade` | `false` | 允许升级任务安装比当前更旧的版本（supervise 模式） |
| `--sites-dict-mb` | `64` | 站点表存储（`lua_shared_dict edgeweir_sites`：当前与上一版站点表，含错误页模板），MiB |
| `--stats-dict-mb` | `16` | 统计计数存储（`lua_shared_dict edgeweir_stats`：各站点每分钟计数，agent 取走前保存），MiB |
| `--purge-dict-mb` | `32` | 清缓存标记存储（`lua_shared_dict edgeweir_purge`），MiB |
| `--purge-markers-per-site` | `1000` | 每站点 URL 与前缀标记上限，超出后合并为全站标记 |
| `--purge-tags-per-site` | `5000` | 每站点标签标记上限，超出后该站点的标记合并为全站标记 |
| `--prefetch-budget` | `4m` | 单批预热时间上限 |
| `--cache-usage-interval` | `10m` | 测量缓存区磁盘用量的间隔（遍历缓存目录，结果随心跳上报） |
| `--stats-interval` | `1m` | 从数据面取出已结束分钟的统计并上报的间隔（1s–1m；只在端到端测试中缩短） |
| `--ban-capacity` | `100000` | 动态封禁条数上限；超出时先淘汰最早的自动封禁 |
| `--ban-dict-mb` | `32` | 封禁存储（`lua_shared_dict edgeweir_bans`），MiB |
| `--cc-dict-mb` | `32` | CC 防护存储（`lua_shared_dict edgeweir_cc`），MiB |
| `--challenge-dict-mb` | `8` | 挑战存储（`lua_shared_dict edgeweir_challenge`），MiB |
| `--tag-dict-mb` | `64` | Cache-Tag 索引（`lua_shared_dict edgeweir_tags`：缓存对象的标签与键时间，按标签清缓存用），MiB |
| `--rate-limit-dict-kb` | `256` | 每个已发布站点的限速计数存储（`lua_shared_dict edgeweir_rate_<站点 id 十六进制>`），KiB，64–65536；满时新计数放行 |
| `--l4-dict-mb` | `32` | 四层应用表存储（`lua_shared_dict edgeweir_l4`：当前与上一版四层应用表，含所用 IP 名单），MiB |
| `--stream-shutdown-timeout` | `2m` | 重载后旧 worker 到时关闭剩余连接，包括 SSE、WebSocket 与四层连接。内存低于 1 GiB 时默认 `30s`，显式 `0` 不限时。 |
| `--reload-timeout` | `15s` | 等待 worker 确认新配置的时限。内存低于 1 GiB 时默认 `60s`。超时后跨 revision 退避。 |
| `--kernel-bans` | `auto` | 平台封禁写入 nftables：`auto`（`nft` 可用且有 `CAP_NET_ADMIN` 时）、`off` |
| `--nft-bin` | `nft` | nftables 可执行文件 |
| `--modsecurity-module` | `auto` | ModSecurity-nginx 动态模块：`auto`（`--nginx-bin` 所属 edgeweir-openresty 的 `modules/` 目录）、文件路径、`off`；只在有站点启用 OWASP CRS 时加载 |
| `--crs-dir` | `/usr/share/edgeweir-openresty/crs` | OWASP CRS 目录（`crs-setup.conf`、`rules/`），`unicode.mapping` 取自同级 `modsecurity/` |
| `--image-workers` | min(4, max(1, CPU 数 / 2)) | 同时进行的 WebP / AVIF 转换数，每个转换是一个只用一个 CPU 的子进程；0 关闭转换（节点不上报 `image-convert-v1`，开启转换的网站不能由它服务） |
| `--no-extensions` | 关 | 关闭节点扩展：不上报 `extensions-v1`、`extensions-v2`、`extensions-node-v1`，从不下载或加载扩展包；控制台无法覆盖 |
| `--extension-keys` | 无 | 发布者公钥文件（Ed25519 JWK，每行一个或 JSON 数组）：扩展包除了控制台的信任库，还必须由其中之一签名 |
| `--sidecar-mode` | `auto` | `auto` 和 `user` 需要独立用户及切换权限，`isolated` 还强制独占身份、资源限制和进程约束，`per-site` 按扩展和站点启动受限进程，`off` 禁止启动 |
| `--sidecar-cgroup-root` | agent 子组的父目录 | 逐站模式的独占 cgroup v2 委托目录，须位于 `/sys/fs/cgroup/` 下 |
| `--sidecar-read-only` | 无 | 仅限严格和逐站模式，以 `扩展ID=/绝对路径` 指定只读 tmpfs 投影目录 |
| `--sidecar-user` | 无 | 独立非特权用户。agent 需 root 或 CAP_SETUID、CAP_SETGID、CAP_KILL 及该用户的组成员资格 |
| `--sidecar-dir` | 状态目录 + `-sidecar` | 边车的扩展包副本、状态与数据 |
| `--image-memory-mb` | `1024` | 正在进行的转换合计可用的内存（MiB）；按像素估算每次转换的需要，超过时返回原图 |
| `--image-timeout` | `8s` | 单次转换的最长时间，超时杀掉子进程并返回原图 |
| `--markdown-workers` | min(4, max(1, CPU 数 / 2)) | 同时进行的 HTML → Markdown 转换数（Markdown for Agents），每个转换是一个只用一个 CPU 的子进程；0 关闭转换（节点不上报 `markdown-v1`，开启该功能的网站不能由它服务） |
| `--markdown-memory-mb` | `512` | 正在进行的 Markdown 转换合计可用的内存（MiB）；按 HTML 大小估算每次转换的需要，超过时返回 HTML |
| `--markdown-timeout` | `5s` | 单次 Markdown 转换的最长时间，超时杀掉子进程并返回 HTML |
| `--debug-log-buffer` | `5000` | 内存中保留的最近日志条数（所有级别，最多 4 MiB），控制台在节点「日志」页签按需拉取；`0` 关闭（节点不上报 `debug-logs-v1`），最多 100000 |
| `--challenge-verify-endpoints` | 空 | 替换第三方验证码的校验地址，逗号分隔的 `类型=URL`（`turnstile`、`recaptcha`、`recaptcha_enterprise`、`tencent`、`aliyun`、`geetest`）；只用于对接模拟服务的测试 |
| `--log-level` | `info` | `debug`、`info`、`warn`、`error` |
| `--log-format` | `text` | `text`、`json` |

节点作用范围的签名 Lua API 2 扩展需要 `extensions-v1`、`extensions-v2` 和 `extensions-node-v1`。它无需网站关联；每个 worker 在全局配置与密钥可用后初始化，网站日志钩子在该网站的扩展之后运行，独立监听器不进入网站请求链。运营者须另行指定监听器的端口、单个 IP 绑定地址与非空 IP/CIDR 地址名单；清单的 `default_port` 只作提示，未绑定的监听器保持关闭。地址名单始终检查原始 TCP peer，不能用 Forwarded 或 X-Forwarded-For 绕过。签名方法之外的请求返回 405；正文上限默认 4096 字节，显式 0 仅接受空正文，包括 chunked 请求，超限返回 413；HEAD 不发送正文。故障与密钥未就绪返回 503，不转交网站或源站。绑定变化须预检并重载；预检或重载失败保留上一份完整配置。停用、总开关或移除会关闭绑定，回滚重新校验并恢复目标绑定。

| 路径 / 端口 | 用途 |
| --- | --- |
| `/var/lib/edgeweir-node` | 状态目录（0700）：`node.key`（0600）、`node.crt`、`ca.crt`、`identity.json`、`config/`（LKG，目录 0700，文件 0600）、`credentials.json`（S3 源站密钥、PURGE 密钥与访问鉴权的 Basic 用户哈希和签名密钥，明文，0600）、`purge.json`（清缓存标记，0600）、`bans.json`（动态封禁与序号，0600）、`challenge-keys.json`（挑战凭证密钥，0600）、`session-ticket-keys.json`（TLS 会话票据密钥，0600）、`health.crt` / `health.key`（健康证书，0600）、`nginx/`（prefix 与 `nginx.conf`） |
| `/var/lib/edgeweir-probe` | 探针状态目录（0700）：`probe.key`（0600）、`probe.crt`、`ca.crt`、`probe.json` |
| `/var/cache/edgeweir-node` | 缓存 zone |
| `/run/edgeweir-node/control.sock` | 数据面控制 API（仅 unix socket） |
| `/run/edgeweir-node/{edge,origin,origin-noverify}.sock`、`origin[-noverify]-{h2,grpc}.sock` | 本地边缘监听与内部回源层 |
| `/run/edgeweir-node/l4.sock` | stream 子系统的控制中继（有四层应用时） |
| `/usr/share/edgeweir-node/lua` | Lua 模块 |
| `/usr/share/edgeweir-node/geoip` | IPinfo Lite 数据库与 `NOTICE` |
| `/usr/lib/edgeweir-openresty` | OpenResty（`nginx/sbin/nginx`），ModSecurity 模块在 `modules/` |
| `/usr/share/edgeweir-openresty/crs` | OWASP CRS |
| `:80` | 收到配置前的 HTTP 监听；此后以配置为准 |

## 构建与测试

依赖：Go 1.27.2、Docker；发布另需 buf、goreleaser、syft。

```sh
make build         # 静态二进制，输出至 bin/
make vet test      # go vet ./... && go test ./...
make test-race     # race detector
make lua-test      # Lua 单元测试（OpenResty 镜像内 resty）
make docker        # 镜像（含 edgeweir-openresty 的构建）；设置 IPINFO_TOKEN 时经 BuildKit secret 内置 IPinfo Lite
make openresty-packages ARCH=arm64   # edgeweir-openresty 的 deb / rpm 与 SBOM，输出至 out/openresty/
make e2e           # 容器冒烟测试：模拟控制台 + 节点 + whoami 源站
make proto-check   # 从 proto tag 重新生成并检查漂移
make snapshot      # 不签名的快照，设置 IPINFO_TOKEN 时内置 IPinfo Lite
make package-check # 检查 dist/ 中的包：构建标签、NOTICE、LICENSE、Lua 模块
make notice        # 修改 go.mod 后重新生成 NOTICE
```

`make e2e` 默认占用 127.0.0.1 的 28080、28081、28090。与其他 compose 项目并行时须同时指定项目名与端口：

```sh
COMPOSE_PROJECT_NAME=node-e2e-2 E2E_NODE_PORT=38080 E2E_PP_PORT=38081 E2E_HELPER_PORT=38090 make e2e
```

开发规范与 proto 生成流程见 [CONTRIBUTING.md](CONTRIBUTING.md)。

### 流式传输检查

在隔离的 Linux 环境设置 `NGINX_BIN` 为配套 OpenResty 可执行文件，`MODSECURITY_MODULE` 为配套模块路径。运行 `go test -tags streamtest -count=1 -v ./internal/render -run TestLiveStream`。测试渲染正式模板，在回环端口启动两个源站，安装站点表，对照十条带时间戳的事件、慢上传、正文拦截、取消、超时、身份隔离和关闭后的请求。对照只关外层、只关内层、两层都关和清空后的普通代理。未指定模块时不测正文拦截。设置 `STREAM_LONG=1` 可另测 310 秒心跳流的请求数和收发字节。每分钟排空一次，分类统计可能延迟出现，按计费计数核对。

同一环境运行 `go test -tags streamtest -count=1 -v ./internal/render -run '^TestStreamProtocols$'`，检查 HTTP/1.1、HTTP/2、HTTP/3、WebSocket、gRPC 尾部和 mTLS。需要 OpenSSL 和支持 HTTP/3 的 curl。可设置 `STREAM_CONFIG` 指向未加密的测试 NodeConfig protobuf，校验内容哈希并采用其中的策略。输入只含一个站点，精确绑定 `chat.test`，设置 `/stream` 按段前缀 GET、POST 仅关响应缓冲（空闲 15 秒），`/upload` 精确 PUT 关闭双向缓冲。两条都绕过缓存。测试使用回环源站。

精确路径优先，其次最长按段前缀，匹配重写后的路径。关闭任一缓冲后绕过缓存，上传不缓冲的站点和规则需要精确的正文大小限制。流式模式和上传限额集合变更会重新渲染配置，旧工作进程按原排空期限结束。相邻回源读写的空闲时间为 15–3600 秒，建立连接、访客慢传和排空期限独立。节点不注入心跳。访问量在请求结束时按入口计一次，`info` 日志记录首头、首正文和结束原因。关闭策略前先检查旧缓存，必要时清理对应 URL。

节点把上传正文限额写入专用代理位置。一个配置中，关闭请求缓冲的站点及适用配置规则合计最多 17 种正文大小上限，含不限大小。超过时节点拒绝渲染并保留原配置。部署前应统一限额。

只要节点渲染了绕过缓存的流式位置，所有站点共用的 CRS 检查位置只向标准错误输出 `crit` 及以上级别的日志，避免 ModSecurity 的拒绝信息带出匹配正文。排查拦截时查看规则 ID 与判定统计。

## 原生扩展边车

逐站回执、只读缓存、升级与恢复步骤见[节点验收与离线清退](docs/node-acceptance.md)。

只安装受信发布者签名的原生代码。先用 `--extension-keys` 固定公钥，核对每台节点的 Linux 架构、动态加载器和依赖库。在线启用时缺少本机 ELF 或可执行入口不匹配会拒绝切换。监听器、扩展总开关和 `--no-extensions` 不因边车模式改变。

严格模式采用 `--sidecar-mode isolated --sidecar-user edgeweir-sidecar`。节点须独占该用户和组，只允许一个活动原生边车。让 agent 和 nginx 使用不同于边车的身份，节点状态目录不允许边车穿越。为可写状态单独分配有容量上限的文件系统。systemd 服务需要 cgroup v2、`Delegate=yes`、`DelegateSubgroup=agent` 和可写的委托子树，包含 cpu、memory、swap 和 pids 控制。默认服务的权限不足，默认镜像也未授予切换身份的能力。不要为此启用特权容器或开放整棵宿主 cgroup。缺少委托时严格模式拒绝启动。

严格模式需要 Landlock ABI 6 及以上。将扩展的 `state` 子目录挂载在限制大小和 inode 数的专用 tmpfs 上。边车只能创建 Unix 套接字，需在宿主另行隔离其他 Unix 服务。限制内存、任务数和 CPU（默认一个逻辑核），禁用交换和子进程，保留线程，丢弃标准输出和错误输出。每次健康检查重新核对进程归属与资源限制。进程隔离无法证明同进程内租户隔离，回报省略 `details.sidecar.isolated`，依赖此能力的部署必须拒绝。

逐站模式采用 `--sidecar-mode per-site`。使用独立的边车用户，启动器须能清空 capability bounding set。每个站点使用独立进程、cgroup、数据索引、可写状态和 Unix 监听套接字。禁止主动连接，包括回源套接字。投影根下须为每个启用站点预建同名只读目录。可用 `--sidecar-cgroup-root` 指定节点独占的空委托子树。全部进程核验通过、单站回执与当前配置匹配时才上报 `details.sidecar.isolated`。具体条件和验证命令见[节点验收](docs/node-acceptance.md)。

逐站模式下，边车用户对站点 cgroup 的父目录只需执行（穿越）权限，不授予写权限。root 在 `umask 077` 下新建的 `0700` 目录会阻止降权后的进程为本站 cgroup 设置 Landlock 规则。可将专用父目录设为 root 所有、权限 `0711`。逐站状态目录 `EDGEWEIR_EXT_STATE` 必须位于限制容量和 inode 数的 tmpfs 上。

以 `--sidecar-read-only example=/run/example-keys` 为指定扩展开放独立只读 tmpfs，目录 0500、文件 0400，属主为独占的边车用户。保持扩展公钥固定，禁止其他服务复用该身份。只把密文作为站点数据，禁止把密钥放进参数、清单、状态、日志或备份。

边车在 `/status` 返回 `receipts: 1` 和当前索引修订时，agent 每页读取 64 站，核对修订、站点集合、顺序和摘要。通过的站点见 `details.sidecar.receipts`，键为小写 UUID，值为 SHA-256。失败或无摘要的站点不计入。超过 512 站、总详情超过 64 KiB、旧字段超过 4 KiB 或分页不完整时，不能确认已生效。旧版摘要保留在 `status`。边车须始终按 `index.json` 中的 `data[].path` 取文件，等全部数据就绪才切换索引。

仅在确认没有副作用时才可返回内部 599。开放策略下，仅 GET 和 HEAD 可在收到 599 后继续。连接失败且没有发送字节时可以走常规路径。写入后的连接中断、已提交的流和普通 5xx 均不自动重放。关闭策略拒绝放行。

升级和恢复时，先摘流并备份节点身份、最后可用配置、信任库、扩展包、边车索引和状态，离线保护备份。恢复时保留撤销记录，从密钥服务重新挂载仍有效的密钥。先更新配套原生包，再成对替换 agent 和 Lua。降级前先切回旧边车可读取的配置，逐站核对所有目标节点的修订、回执和真实响应。缺回执或旧版无法执行只读约束时保持摘流。不要恢复已撤销密钥。用 `test/e2e/sidecar-resume.sh` 验证回源次数，在隔离的委托服务内用 `test/e2e/sidecar-isolation.sh` 核对宿主限制。

## 验证发布物

发布物由 GitHub Actions 从 tag 构建，可复现（`-trimpath`，时间戳取提交时间）；各发布物内的 IPinfo Lite 以 `NOTICE` 中的 sha256 标识。edgeweir-openresty 的包从 `packaging/openresty/sources.lock` 固定的源码构建：每个源码校验 SHA-256，上游有签名的另按固定公钥校验 PGP 签名，同一输入的构建结果逐字节相同。`checksums.txt` 覆盖全部压缩包、安装包（含 edgeweir-openresty）与 SBOM，经 cosign keyless 签名；每个发布物附 SLSA 构建来源证明。

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/marvinli001/edgeweir-node/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt
gh attestation verify edgeweir-node_<版本>_linux_amd64.tar.gz --repo marvinli001/edgeweir-node
```

## 已知限制

- 启用 OWASP CRS 的站点每个请求约多 0.5 ms CPU，请求体在回源前读完再检查，响应体不检查（见 ARCHITECTURE.md §3.18）。
- 证书材料保存在 `certificates.json`（0600），主机管理员可读取；TLS 会话票据密钥保存在 `session-ticket-keys.json` 与 nginx 前缀下的 `conf/tls-tickets/`（均为 0600）。
- 统计 RPC V2 不兼容旧版控制台，控制台与节点须同步升级。
- 每个已发布站点占用固定 256 KiB 限速计数分区，每集群最多 512 个已发布站点。见[限速存储](docs/rate-limit-storage.md)。
- 自升级仅覆盖 agent 与 Lua；监督进程、cosign 与 OpenResty 随系统包或镜像升级，且优先于状态卷中较旧的自升级版本。
- 非 root 容器以 filecap 授予 agent 的 `CAP_KILL/SETGID/SETUID`，需要先通过镜像或系统包更新监督进程，才能安全传给无 filecap 的自升级 agent；旧监督进程无法由候选版本追溯修复。新监督进程仅向已声明支持入口清理的目标临时传递这三项既有权限，agent 在启动 nginx 等子进程前清除 inheritable/ambient，边车也只在切换用户的内部引导阶段接收它们。无此支持的旧升级包会在带权限执行前被拒绝并回滚；自带所需 filecap 的安装基座沿原路径运行。需要临时传递权限的目标必须采用官方的非 cgo 构建，原 systemd 的 `NET_BIND_SERVICE/NET_ADMIN` ambient 配置保持原行为。

## 安全

- 节点私钥（ECDSA P-256）在本机生成，不离开节点；注册时按 `--ca-sha256` 固定控制台 CA。
- 注册后所有 RPC 使用 mTLS；数据面控制 API 仅监听 unix socket。
- 配置回执在应用前持久化；控制台恢复数据库后，仅经其认证的更高 revision 可推进发布序号。
- 出站连接：控制通道仅连接注册时的控制台；数据面连接已配置源站，agent 探测开启主动健康检查的源站（同一地址策略），启用 OCSP 检查时连接 OCSP 响应方；探针（含兼任探针的节点）连接控制台给出的节点地址。
- 探针私钥同样在本机生成（0600），首次注册前按 `--ca-sha256` 固定 CA；HTTPS 探测不校验节点的自签名健康证书，只判断可达。
- 控制台不保存 SSH 凭据。
- 无厂商回连，无许可证校验，无遥测。

漏洞通过 [GitHub 私密漏洞报告](https://github.com/marvinli001/edgeweir-node/security/advisories/new)提交，见 [SECURITY.md](SECURITY.md)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 节点架构 |
| [SECURITY.md](SECURITY.md) | 安全模型与漏洞报告 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 开发规范与 proto 生成流程 |
| [HTTPS 与证书](https://github.com/marvinli001/edgeweir/blob/master/docs/guide/https.md) | 证书、协议与 TLS 策略 |
| [规则](https://github.com/marvinli001/edgeweir/blob/master/docs/guide/rules.md) | 规则、IP 名单与 GeoIP |
| [访问日志](https://github.com/marvinli001/edgeweir/blob/master/docs/guide/access-logs.md) | 访问日志采集与存储 |
| [节点升级](https://github.com/marvinli001/edgeweir/blob/master/docs/guide/node-upgrades.md) | 签名升级、试运行与回滚 |

## 许可证

[AGPL-3.0-only](LICENSE)，允许合规商用。开源核心与商业产品的边界见 [LICENSING.md](LICENSING.md)。

内置 GeoIP 数据：[IPinfo Lite](https://ipinfo.io/lite)，[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)。IP address data is powered by [IPinfo](https://ipinfo.io).

`network-counters-v1` 上报非回环网卡的原始 Linux RX/TX uint64 字节计数、启动标识与采样时间；读取失败时不返回计数，不会伪报为零。控制台可据此持久化节点流量限额，不依赖商业授权；限制上联流量时应明确选择网卡，避免重复统计桥接与隧道流量。

### 本机只读缓存

`extensions-cache-only-v1` 依赖带请求级只读补丁的 edgeweir-openresty 1.31.1.1-7。Agent 启动时探测符号。先升级运行时和全部目标节点，核对控制台的节点能力与保护回执，再下发启用配置。停用扩展后保留匹配请求的拒绝约束，不要让不支持约束的节点接收旧页面流量。使用 `NGINX_BIN=/path/to/nginx bash test/e2e/cache-only.sh` 验证新鲜命中、冷缓存和过期后台路径。

## 华为云 OBS

自定义 Lua 安装目录时，`enroll` 与 `run` 使用同一个 `--lua-dir`。加入已启用 OBS 的集群前须安装签名模块和配套回源脚本。

`origin-obs-v1` 需要配套的 agent 和 OBS Lua 模块。仅直连桶的节点为 GET、HEAD 添加 [OBS 原生 Header 签名](https://support.huaweicloud.com/api-obs/obs_04_0010.html)。使用 HTTPS 校验区域桶域名，不做匿名探测，不跟随重定向。节点状态目录须保密，`credentials.json` 的 OBS 凭据使用本机 `obs.key`（0600）加密。降级前移除 OBS 源站并确认配置已应用。

百分号转义仅解码一次，加号按字面值处理。拒绝空路径段、点路径段和非法转义。按 UTF-8 字节重新编码发送。仅允许 `versionId` 和六项 `response-*` 响应覆盖参数，按键排序，拒绝重复键和空值，移除访客签名参数。同组有多个候选且包含 OBS 时绕过缓存。

### 跨节点联防

`defense-v1` 使用独立的 8 MiB 共享内存和有界上报队列。在入口访问策略和灰名单限速之后、缓存查询之前按 5 秒精确计数，缓存命中计一次。预热、本地监听、内部重定向、子请求、挑战资源、ACME 与上层转发不参与。每站每桶最多 4096 个键，超限标记溢出，空桶也上报。维度缺失独立计数。队列满或过期丢弃完整报告，控制台按缺报处理。

`GetDefense` 的新代次全量替换本站挑战，匹配 GET/HEAD HTML 请求，保留更严格的挑战。单 IP 处置复用 `GetBans`。各动作按绝对时间失效，断联不续期。回退前暂停策略并等待同步或到期。
