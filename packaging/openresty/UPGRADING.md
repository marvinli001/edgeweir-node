# ModSecurity 安全升级

本次配套包修订为 `edgeweir-openresty` 与 `edgeweir-openresty-modsecurity` 的 `1.31.1.1-8`。两个包必须配套安装，nfpm 依赖继续要求版本及修订完全一致。容器与 deb/rpm 共用源码锁、补丁和构建步骤。

## JA3 与运行时

修订 8 在静态 OpenSSL 中增加 `edgeweir_client_hello_extensions`，仅在 ClientHello 回调中借用原始扩展向量。[OpenSSL 的识别列表](https://docs.openssl.org/3.5/man3/SSL_CTX_set_client_hello_cb/)会忽略未知扩展。升级 OpenSSL 时需重新核对补丁和 `PACKET` 的生命周期，并运行 `NGINX_BIN=/usr/lib/edgeweir-openresty/nginx/sbin/nginx python3 test/e2e/ja3.py`。离线高基数验证使用 `resty -I lua --shdict 'edgeweir_topstats 1m' test/lua/ja3_cardinality.lua`。

逐台更新原生包、agent 和 Lua 并重启。注册和启动时分别探测。自定义安装在注册时配置与运行阶段一致的 `EDGEWEIR_NGINX_BIN` 和 `EDGEWEIR_LUA_DIR`。节点加载实际采集器并解析所有必要符号后才报告 `ja3-v1`。只更新 agent 时，旧运行时仍可服务无强依赖的配置。回退前删除平台规则、站点规则、动作、缓存条件及限速键中的引用，关闭日志和聚合，确认所有节点已应用无依赖修订，再回退运行时。历史行保持原值。

## 官方来源与构建

已核对官方 [libmodsecurity 3.0.18](https://github.com/owasp-modsecurity/ModSecurity/releases/tag/v3.0.18)、[3.0.19](https://github.com/owasp-modsecurity/ModSecurity/releases/tag/v3.0.19)、[连接器 1.0.5](https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/tag/v1.0.5) 和 [1.0.6](https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/tag/v1.0.6)。2026-12-25 核对时最新正式版本为 3.0.19 与 1.0.6，官方建议配套使用。

| 组件 | 源码包 SHA-256 |
| --- | --- |
| libmodsecurity 3.0.19 | `4e8f62b55980e8fc922750878105be7720a8f3286faafa57a2bf8c3f5a68dc81` |
| ModSecurity-nginx 1.0.6 | `0690db2e4243cade85848a3c9833d0e20e44707613681717f6ab3909f2d6aba3` |

两份源码包均提供独立 PGP 签名，已用仓库固定主指纹 `0B2BA1924065B44691202A2AD286E022149F0F6E` 核验。发布构建仍由 `fetch.sh` 严格检查摘要、单一公钥与 `VALIDSIG` 主指纹。两者仍使用 Apache-2.0，构建继续核对许可证并生成 NOTICE/SBOM。

生产构建基线保持 AlmaLinux 9.7、glibc 2.34、GLIBCXX_3.4.29 上限。libmodsecurity SONAME 仍为 `libmodsecurity.so.3`，连接器必须针对本次私有库和相同 nginx 构建重新编译。未修改 OpenResty、PCRE2、OpenSSL 或 CRS 的锁定版本。

3.0.19 已包含关闭请求体读取时仍运行 phase 2 的修复。真实 CRS 4.29.0 的查询／请求体回归，以及 `SecRequestBodyAccess`、`ctl:requestBodyAccess` 的开关回归通过后，删除了旧 `modsecurity-request-body-phase.patch`。1.0.6 未提供本项目使用的日志变量，因此保留并重定位 `modsecurity-nginx-log-vars.patch`。上游已负责设置 `intervention_triggered`，补丁沿用上游的执行路径。

## 可见行为变化

- libmodsecurity 修复 multipart、XML、转换函数和参数限制等安全问题。部分模糊或损坏输入会新增解析错误，部分过去被容忍的配置会拒绝加载。请求体关闭时仍执行 phase 2，请求体变量不解析。
- 连接器在 access 阶段执行请求检查。location 级 `return` 等提前结束的请求不经过 WAF，因此放行／阻断回归必须使用真实内容或代理处理器。
- 内部跳转后应用目标 location 的规则。WAF 拒绝的请求不能经继承 WAF 的命名 `error_page` 或 `post_action` 继续访问源站。错误页和审计响应部分可能与旧版本不同。不能为恢复错误页而给回源目标关闭 WAF。
- 上游 1.0.6 在 WAF 开启时清除客户端 `Range`／`If-Range` 并关闭响应 range filter。本地兼容补丁只为事务自身规则集明确配置 `SecResponseBodyAccess Off` 的请求保留 Range、If-Range 和分片。开启或未明确配置时保留上游防护。反向代理仍可能通过 `$http_range` 转发原始头，响应体检查开启时必须另外配置回源请求完整对象，不能依赖客户端头指针清理。
- 已压缩的响应体不交给 libmodsecurity，不计入响应体限制，也不写入审计响应体。响应压缩与明文响应检查需要分别验证。
- 103 Early Hints 默认不转发。官方提供 `modsecurity_early_hints pass` 恢复转发，但本次不自动启用该选项。

## 验证入口

`test/waf-native.py NGINX MODULE --reloads 42` 使用本地合成源站，检查 phase 2、表单／JSON 解析、请求体限制、规则 ID、审计、内部跳转、拒绝不回源、压缩响应和真实预检／HUP。`--reloads 240` 可运行较长的相同功能回归。它不替代 cgroup 内存测量和完整节点集成。

`test/upstream-native.sh NGINX MODULE CONNECTOR NGX_TESTS` 在隔离网络内运行官方连接器回归，包括审计、请求体、内部跳转、错误页、压缩、Range、缓存分片和 103。本次核对的 nginx-tests 提交为 `11755ea5a3c8bc6108f3b5b87cfc63b03d3ab992`，源码应使用该固定提交。

`test/instabox-native.sh SOURCE_ROOT WORK_DIR` 可使用 InstaBox 已有宿主工具链做独立功能构建，临时文件放入指定根分区目录。它不代替 AlmaLinux 发布构建、ABI 验证、deb/rpm 安装或多架构验收。应在项目要求的 heavy 锁下运行。

构建失败后可用 `--resume-openresty` 只恢复 OpenResty 步骤，保留已编译的依赖和 libmodsecurity。OpenResty 配置器仅用 `can_run("ldconfig")` 查找工具，未提供路径选项。宿主缺少搜索路径时，脚本只在已存在的 `~/.local/bin` 搜索目录创建临时链接，退出即删除，不修改环境搜索路径。

`test/verify-native.sh SOURCE_ROOT WORK_DIR` 在独立网络和独立 cgroup 中重复功能回归，记录每轮预检、响应确认的配置代号、进程 PSS／Private_Dirty、服务内存、PSI、swap 与 OOM 事件。该夹具的 940 MiB 限制只覆盖测试服务，宿主仍是较大内存机器。它没有 supervisor、agent 和完整渲染配置，不能作为整机预算、生产配置代号或完整 42／240 轮内存验收的证据。

`modsecurity-nginx-response-body-range.patch` 使用与私有库一起锁定的 C++ 头文件查询 `Transaction::m_rules->m_secResponseBodyAccess`，不复制结构布局，不改库 ABI。3.0.19 的 `appendResponseBody()` 和 `processResponseBody()` 使用同一属性，且该版未实现 `ctl:responseBodyAccess`。只接受明确的 `FalseConfigBoolean`，不根据 location 名称、规则引擎关闭、Content-Type 或压缩状态猜测。内部跳转继续使用上游的 `rules_origin` 事务切换，请求检查、响应头检查、审计和日志变量均保留。升级库时必须重新核对这个接口和事务开关。

Node 的 `modsecurity.conf.tmpl` 已明确配置响应体检查关闭。`@edgeweir_waf_<limit>` 继续复用含 `slice 1m` 的 `edge_proxy`，通过 `$edgeweir_range`／`$edgeweir_if_range` 转发请求。`test/waf-range.py` 复现这组 volatile map、Lua 命名跳转、真实源站、1 MiB 分片与缓存路径，并同时验证响应体检查开启的子 location 和不同主机规则隔离。`40-tree.sh` 在容器和 deb/rpm 共用构建中运行该夹具。

`test/instabox-range-module.sh SOURCE_ROOT WORK_DIR` 只在复制后的独占 host-only prefix 中构建连接器。它重新核验固定源码的签名和摘要，使用相同 nginx 补丁，不重建或替换已有 libmodsecurity。发布构建继续走完整 AlmaLinux 流程。

103 需区分可信扩展生成的 Link 与源站转发。Node 的扩展 access/access_late 调用位于 WAF 命名跳转之前，FFI 拒绝内部请求，因此不能仅因为上游默认丢弃已有事务的 103，就在整个模板全局开启 `modsecurity_early_hints pass`。该选项会原样转发未经响应阶段检查的临时头。`test/waf-early-hints-ffi.t` 分别检查事务默认丢弃、显式 pass、原始 location 发送后命名 WAF 仍执行 phase 2 的 HTTP/2 路径。HTTP/3 和完整 Node 扩展路径还需集成验证。

响应体 phase 4 的拒绝不能保证收回已经发送的字节。对相同的 3,145,744 字节合成响应、客户端 `bytes=0-31` 及显式完整回源配置，上游原模块和 Range 候选模块均返回完整 200 响应及合成标记，随后记录规则 `320004` 的 phase 4 deny。`test/verify-native.sh SOURCE_ROOT WORK_DIR range-late-upstream range-late` 保留该诊断，其中上游模块放在 `WORK_DIR/upstream-modsecurity.so`。诊断退出 0 只表示采样完成，不能作为阻断成功。连接器在末尾执行 phase 4，并逐批向下游转发已读缓冲区，具体实现见上游 `ngx_http_modsecurity_body_filter.c`。本地兼容补丁不改变该路径，Node 现有响应体检查明确关闭。若集成需要响应体零泄露，必须另行设计有界完整缓冲，不能把 `proxy_buffering on` 当成这个保证。

## 原生内存优化边界

保留完整事务、规则集、实例和配置池清理。3.0.19 的 `RulesSetProperties` 析构会删除 debug/audit log 对象，后者继续析构 writer，目前未证明这些路径只有私有内存释放，因此不跳过最终 worker/helper 的规则析构。

本次不加入 `malloc_trim`、试验性分配整理、`mallopt` 或 `mallinfo2` 发布代码。需要先在实际发布工具链和 libc 下完成独立消融、退出审计与内存测量。

## 已完成的独立验证

2026-12-25 在既有 InstaBox 的 amd64、Linux 6.18.60、Debian GCC 14.2.0、glibc 2.41 上完成宿主功能构建。保留已编译的 libmodsecurity，从 OpenResty 步骤恢复成功，临时 `ldconfig` 链接已删除。该组功能产物实际依赖最高 `GLIBC_2.38`，不用于发布。

随后通过 `test/lowmem/native_packages.sh` 在独立 Docker 数据目录完成 AlmaLinux 9.7 的 amd64 配套 deb/rpm 构建，构建及内置 CRS、Range 回归均退出 0。产物通过 `GLIBC_2.34` 和 `GLIBCXX_3.4.29` 上限校验。两个 Docker 入口继续共用同一原生构建阶段。arm64、系统包管理器安装与完整节点镜像验证仍须分别完成，构建成功不代替这些验证。

独立网络和独立 cgroup 的 42／240 轮预检、HUP、响应代号确认及旧进程退出各重复三次，全部功能断言通过。峰值中位数分别为 20.58／25.85 MiB，最后一轮回落中位数为 18.23／23.41 MiB，均无 OOM，swap 用量为零。846 次重载的 HUP 到新代响应 p95 为 0.117 秒，新代响应到旧进程退出 p95 为 0.103 秒。这些结果来自少量合成规则和合成源站，未复现 24 server／849 条规则、完整 Node、cache helper 或旧版对照，不能推断生产内存降幅。

240 轮后半段服务内存仍增长约 24～25 KiB／轮，主要包含采样／审计文件的文件缓存。整段 `file` 增长约 5.1 MiB，`anon` 约 1.05 MiB，`shmem` 没有增长。这组短测尚不能证明原生内存长期有界，也不能把服务总量变化直接认定为规则集泄漏。

上游连接器 24 个真实集成脚本的 489 项检查和 60 项原生运行时测试通过，覆盖 HTTP/1、HTTP/2 的 Early Hints、Range／缓存分片、内部跳转、错误页、审计和拒绝不回源。测试夹具仅适配 OpenResty 的版本／错误页品牌，并对异步审计记录增加有界等待，保留精确计数断言。另有 98 项官方 libmodsecurity 请求体开关、JSON 和 multipart 回归全部通过，真实 CRS 4.29.0 的 27 项夹具断言通过。JSON 的最初失败来自夹具误用 `ARGS:payload`，已按官方 `ARGS:json.payload` 修正并验证实际规则命中。宿主构建的 YAJL、libxml2、PCRE2 均使用私有依赖。

加入 Range 兼容补丁后，独立 host-only 模块重建成功，489 项官方集成检查、60 项运行时检查和真实 CRS 的 27 项检查再次通过。官方 Range 回归中只有明确关闭响应体检查的单项预期从 200 更新为 206，其他安全断言保留。新增 HTTP/2 FFI 夹具后共 25 个脚本、499 项检查通过。该夹具同时证实 103 可以早于后续 WAF 403，不能将临时提示当成最终请求放行。候选模块另完成一轮 42／240 次逐轮预检、HUP、代号确认和内存采样，均无 OOM、无 swap。这一轮仍是合成 native 夹具，不能替代主会话的完整 Node 内存验收。

最终 Range 夹具在普通用户启动、root 启动后 worker 降权两种情况下，各完成 50 项断言。包含客户端 Range／If-Range、后缀请求、跨 1 MiB 分片、缓存命中及命中后阻断、压缩、命名跳转、响应体检查重新开启、跨主机隔离、规则 ID 和审计，均无 OOM、无 swap。临时目录只含合成数据并允许降权 worker 遍历，未以 root worker 代替真实降权场景。

## 灰度与回滚

先在隔离环境构建和安装两个新配套包，验证 `nginx -V`、包内组件清单、真实放行／阻断、规则 ID、TLS、缓存及分层路径，再在单个测试节点运行低流量和重载回归。十二小时低流量长测按用户要求取消，未运行，耐久性结论不覆盖该时长。完整验收和生产灰度需单独记录，不能用源码核验代替。

只更新 agent 不会替换系统中的 OpenResty、动态模块或私有 libmodsecurity，也不会取得本次原生安全修复。系统包更新必须安装两个 `1.31.1.1-8` 配套包并确认新进程实际加载它们。容器需要使用重新构建的完整镜像。`edgeweir-node version --runtime-requirements` 和启动日志会报告最低配套包及组件要求。

保留上一个已验收的完整 agent、Lua、OpenResty 及模块组合和 LKG。回滚时整体恢复配套原生包或镜像，通过预检后切换，不混用新旧动态模块与库。回滚到旧原生版本会重新暴露官方已修复的安全问题。本次没有证据把 JP1 故障归因于某个请求或某一安全漏洞。


### 本机只读约束

修订 7 增加 nginx-cache-only.patch。ngx_http_ffi_cache_only 在主请求上单向锁定，文件缓存打开不争填充锁，过期时不获取更新权，上游模块在后台更新及建立连接前拒绝非新鲜命中。先逐台摘流升级原生运行时与 Agent，再核对 extensions-cache-only-v1。不可仅替换 Lua。站点保留保护记录时，降级前必须将不支持该能力的节点移出全部入口，不能只等规则过期。
