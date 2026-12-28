# 节点验收与离线清退

## 安装、接流与回滚

使用同批次的 agent、Lua、OpenResty 主包和对应的 ModSecurity 模块。核对签名、平台、摘要和 `edgeweir-node version --runtime-requirements`。线上升级通道只替换 agent 和 Lua，原生包需要在摘流后另行安装。先在隔离网络启动，逐节点核对版本、能力、应用修订及内容哈希，再核对扩展摘要、边车逐站回执及访客响应。切换前先从负载均衡和 DNS 撤流，等待连接排空。单机先停后起会中断访问。受管 OpenResty 收到退出请求后先优雅退出，超时后终止本次启动的进程组。

| 组合 | 接流条件 |
| --- | --- |
| 1.10.1 和 1.31.1.1-6 | 不具备只读保护，不接收仍有受保护页面的域名 |
| 含只读能力的节点配 -6 | 缺少原生符号，禁止启用 |
| 含只读能力的节点配 -7 | 所有入口实际报告 `extensions-cache-only-v1`，控制面持久保留保护记录，签名包版本范围匹配，逐节点完成探测后方可启用 |
| 预发布版本或未知构建 | 预发布按语义版本优先级比较，未知版本拒绝有节点版本要求的扩展 |
| 旧边车、分页不全、离线、错代或摘要不符 | 禁止依据健康状态推进灰度、回收历史制品或降级 |

先恢复单版本部署，等所有节点逐站回报目标摘要，再降级运行时。失败时继续保留可用配置和撤销记录。切换、删除、重建站点或把域名转到其他集群前，必须单独核实新入口保留旧页面标签保护。节点校验相邻表中同名域名的约束和修订，无法为离线备份之外丢失的历史或域名迁出后再接入推断保护记录。

Linux 钩子按单调墙钟计时。常规调用限 10 ms，日志同时记录超时时间和期间 worker 线程消耗的 CPU 时间。控制套接字的 `GET /v1/extensions` 按扩展摘要累计 `access_late_calls`、`access_late_wall_us` 和 `access_late_worker_cpu_us`。同一轮起止值相减可得到调用次数与两种耗时。线程时钟不计被调度出去的时间，协程让出期间可能包含其他请求的执行。两者之差还可能包含等待，单凭差值不能判定根因。排查时同步看 `cpu.max` 与 `cpu.stat` 的 `nr_throttled`、`throttled_usec` 增量。让构建器和浏览器使用独立资源，避免过低的配额和长时间节流。按生产负载重跑测试，任一轮出现故障均需调查。

## 逐站进程

`--sidecar-mode per-site --sidecar-user edgeweir-sidecar` 适用于只接收请求的站点级原生扩展。禁止发起 IP 和 Unix 连接，不提供回源套接字。进程只收到自己的 `EDGEWEIR_EXT_SITE_ID`、单站 `EDGEWEIR_EXT_DATA/index.json`、可写的 `EDGEWEIR_EXT_STATE` 和独立监听地址。站点标识取自节点解析结果，套接字路径由 agent 经控制套接字分发。普通流量不进入边车上游。每站按清单单独限 CPU、内存、进程数，禁用 swap。为全体站点留足总内存、CPU 和 tmpfs 容量，逐站上限不提供宿主总容量保证。

启动器需要切换身份、设置 cgroup 及清空能力边界集的权限。容器中使用 root 启动器和 `--nginx-user edgeweir`，保留默认 SETPCAP。只将本节点的空委托子树按相同绝对路径读写挂入并指定 `--sidecar-cgroup-root /sys/fs/cgroup/<子树>`，不要开放整棵宿主树。原生 systemd 环境可沿用 `DelegateSubgroup=agent`。

站点 cgroup 的父目录只需允许边车用户执行（穿越），不要授予该用户写权限。root 在 `umask 077` 下用普通 `mkdir` 创建的目录权限为 `0700`，启动器切换到边车身份后无法穿越该目录，设置 Landlock 规则时会因打不开本站 cgroup 而退出。可将本节点专用的委托父目录设为 root 所有、权限 `0711`，并确保上级目录也可穿越。只调整该父目录，不递归修改控制文件或整棵 cgroup 树。

边车根目录需可执行。逐站可写状态目录 `EDGEWEIR_EXT_STATE` 必须位于同时限制容量和 inode 数的 tmpfs 上。逐站投影示例为 `--sidecar-read-only example=/run/example-keys`，将宿主 tmpfs 只读挂入，根可穿越，每个站点建同名的 0500 目录，文件 0400，均归边车用户。未配置数据的站点也预建空目录。密钥服务须在目录内原子替换租约与密钥，避免替换已授权的目录 inode。

每秒巡检一次，核对进程归属、身份、进程状态、能力集、NoNewPrivs、seccomp、目录与只读挂载、socket 对端及限额。Landlock 规则由 exec 线程在启动前设置，运行中不可放宽。巡检过期三秒即无法续报。正常退出、漂移及探测失败触发状态更新，控制面还须独立校验心跳时效、配置和在线状态。只有全部已启用站点逐一核验通过并满足当前修订的回执协议，才有 `isolation_mode=per-site`、`isolation_verified=true`、`isolated=true`。空站点可计入 `verified_sites`，不会产生部署摘要。授权还须单独检查目标站点部署摘要、失败状态和 `status.binding_lease`，进程隔离不代替租约校验。禁用、撤销和降级时不得沿用上次的隔离结果。

候选镜像中的 `/usr/share/doc/edgeweir-node/THIRD-PARTY-NOTICES` 随构建汇总模块缓存中的原文、编解码库声明、验证器许可、原生组件声明和 Debian 软件包清单。系统包的原文保留在各包的 `copyright` 和 `/usr/share/common-licenses`。原生包修订见 `/usr/share/doc/edgeweir-openresty/VERSION`。

## 密钥与恢复

只接受受信发布者的签名扩展。节点身份、控制面信任根和站点解封材料分别管理。固定发布者公钥，将密钥服务维护的当前版本、撤销下限与期限独立于普通备份保存。投影限指定扩展的只读 tmpfs，使用独占身份。站点数据只分发密文，边车必须逐次验证目标、修订、有效期限和绑定。切断投影、撤销或降级时，先验证旧站点响应已停用再恢复流量。密钥服务不可用时禁止回落到历史密钥。不要把同一进程内的租户视为已由 [Landlock](https://docs.kernel.org/userspace-api/landlock.html) 隔离。共享身份、其他可达的 Unix 服务和同进程内存仍需独立控制。严格模式不声明租户隔离能力。

停止服务，只对隔离恢复副本操作。逐一展开备份、压缩日志与旧版本目录。由保密渠道在受控内存中提供已撤销值的 JSON 字符串数组，每次最多 1 MiB，每项最多 8192 字节。清单不要写进 shell 参数、历史或输出。先轮换并隔离原始归档，禁止就地清除原始备份。

```sh
CGO_ENABLED=0 go build -trimpath -o /private/tools/edgeweir-scrub ./cmd/edgeweir-scrub
edgeweir-scrub -root "$COPY" < "$INVENTORY"
edgeweir-scrub -root "$COPY" -clean "$CLEAN" < "$INVENTORY"
edgeweir-scrub -root "$COPY" -clean "$CLEAN" -apply < "$INVENTORY"
edgeweir-scrub -root "$COPY" < "$INVENTORY"
```

工具扫描普通文件中的已知原文、Go JSON 转义值、标准 Base64 和无填充 URL Base64。报告只含遍历序号和计数。退出 0 表示该次扫描未再命中或全部命中已替换，1 表示仍有命中，2 表示输入、权限、符号链接、特殊文件、空目录或替换材料问题，均需排查。使用只包含普通文件和目录的私有静止副本，不允许其他进程并发写入。

在独立的 `CLEAN` 树按原相对路径提供经审批的完整替换文件。日志需脱敏，缓存重新生成，配置由可信控制面重新生成，站点数据重新加密。单个替换件限 128 MiB，`.binpb` 额外验证配置内容哈希。工具逐文件原子替换为 0600，缺件时可部分完成。补齐后重跑，独立复扫，再按安装要求恢复属主和权限。必须再次验证索引、签名、站点摘要和撤销状态。未知值、其他编码、压缩层和外部数据库需分别检查。原备份继续隔离，所有后续恢复都执行同一门禁。

## 原生主机复验

准备与目标架构相同的干净 Linux 构建机，安装 Go、Docker Buildx、Syft、dpkg、binutils、curl（HTTP/2 和 HTTP/3）、jq、Python 3、systemd 和 util-linux。先核对主机、并发任务、容器、内存和磁盘。使用空的独立工作目录和构建器，按部署环境约定加锁。从干净 Git 归档执行，设置真实的 `VERSION`、`COMMIT`、`DATE`，`PREVIOUS` 指向已验签的旧版原生树。amd64 和 arm64 分别执行。

```sh
flock /data/locks/check.lock bash -ec 'go vet ./... && go test ./...'
flock /data/locks/heavy.lock bash test/e2e/native-candidate.sh "$ARCH" "$PREVIOUS"
```

已有离线候选时，先独立核对归档 SHA-256，解包到专用目录，再在仅有回环网络的命名空间内以非特权身份执行 `bash test/e2e/native-node.sh "$RUNTIME" "$PREVIOUS"`。测试主动暂停自己的一个 worker 以验证强制关闭。只在专用委托服务内运行 `sidecar-isolation.sh`。归档与原始日志保存后，清理自有目录与构建器。单机测试不能证明双架构部署收敛、混合节点路由或完整灾难恢复。
