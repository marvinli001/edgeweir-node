# 参与贡献

欢迎参与 Edgeweir 边缘节点的开发。本仓库是节点侧：Go agent（`edgeweir-node`）加 OpenResty（Lua）。控制面在 [edgeweir/edgeweir](https://github.com/marvinli001/edgeweir)。

## 许可证

本项目使用 [AGPL-3.0-only](LICENSE)，允许合规商用。提交贡献即表示你同意你的贡献以 AGPL-3.0-only 授权，并确认有权这样做；不自动授予项目方闭源再许可权。开源核心与独立商业运营产品的范围见 [LICENSING.md](LICENSING.md)。

## 开始之前

- 新功能、新依赖、proto 变更等较大的改动，请先开 issue 讨论。
- 安全问题不要开公开 issue，请按 [SECURITY.md](SECURITY.md) 使用 GitHub 私密安全公告。

## 开发环境

| 工具 | 版本 | 用途 |
|---|---|---|
| Go | 1.27.2（`go.mod` 中为 `go 1.27.2`） | 构建、测试 |
| Docker | 近期版本 | 构建镜像、Lua 测试、e2e 冒烟测试 |
| buf | 1.73+ | 重新生成 proto 代码 |
| goreleaser | 2.x | 检查发布配置、本地构建快照 |
| syft | 近期版本 | goreleaser 生成 SBOM 时使用 |
| cosign | 可选 | 本地验证签名 |

## 常用命令

`make help` 列出所有目标。

| 命令 | 作用 |
|---|---|
| `make build` | 构建静态二进制到 `bin/edgeweir-node` |
| `make vet` | `go vet ./...` |
| `make test` | `go test ./...`，单元测试和进程内集成测试 |
| `make test-race` | 带 race detector 跑测试 |
| `make lua-test` | 在 OpenResty 镜像里用 `resty` 跑 Lua 单元测试 |
| `make e2e-rule-replay CORE_DIR=../edgeweir` | 用控制面共享样本逐阶段对照试算与真实节点，需要已构建的 `bin/edgeweir-node` |
| `make docker` | 构建节点容器镜像；设置 `IPINFO_TOKEN` 时以 BuildKit secret 下载并内置 IPinfo Lite（按 UTC 日期缓存，每天最多下载一次；IPinfo 限制每日下载次数），不设置或下载失败时不含 GeoIP 数据 |
| `make e2e` | 容器冒烟测试（假控制面 + 节点 + 源站） |
| `make proto` | 从 proto git tag 重新生成 Go 代码 |
| `make proto-check` | 重新生成，若与已提交的代码不一致则失败 |
| `make openresty-packages ARCH=amd64\|arm64` | 从 `packaging/openresty/sources.lock` 的源码构建 edgeweir-openresty 与 edgeweir-openresty-modsecurity（deb、rpm）和 SBOM，输出到 `out/openresty/`；`goreleaser` 把它们计入 `checksums.txt` |
| `make pin-check` | 第三方镜像没按 digest、GitHub Actions 没按 commit SHA 固定时失败（`scripts/check-pins.sh`，CI 运行） |
| `make release-check` | 校验 goreleaser 配置 |
| `make snapshot` | 本地构建发布物，不发布，不签名 |
| `make package-check` | 检查 `dist/` 中的 deb、rpm、tar.gz：二进制以 `nodynamic,wasm2go` 构建、不链接 purego 与 wazero、`NOTICE` 与仓库一致且列出全部模块、带 LICENSE 与 Lua 模块（`scripts/check-packages.sh`） |
| `make notice` | 修改 `go.mod` 后重新生成 `NOTICE`（`scripts/notice.sh`；新模块先核实许可证并加入脚本的清单） |

提 PR 前，`go vet ./...` 和 `go test ./...` 必须通过。另外：

- 改了 Lua：跑 `make lua-test`
- 改了渲染、数据面或镜像：跑 `make e2e`
- 改了 goreleaser 配置：跑 `make release-check`
- 改了 Dockerfile、compose、Makefile 的镜像或工作流：跑 `make pin-check`（见下方「更新固定的镜像与 Actions」）

## 提交规范

使用 [Conventional Commits](https://www.conventionalcommits.org/)：

```
<type>(<scope>): <简短描述>
```

- type：`feat`、`fix`、`docs`、`test`、`build`、`ci`、`chore`、`refactor`、`perf`
- scope 示例：`enroll`、`agent`、`configir`、`render`、`dataplane`、`engine`、`lua`、`proto`
- 破坏性变更在 type 后加 `!`，或在正文写 `BREAKING CHANGE:`

示例：

```
feat(render): render resolver block from NodeConfig
fix(enroll): reject CA that does not match the pinned sha256
feat(proto): bump contract to proto/v0.1.1
```

推荐用 `git commit -s` 加上 `Signed-off-by`（DCO），但不强制。

## 更新固定的镜像与 Actions

第三方镜像按 `tag@sha256:<digest>`、GitHub Actions 按 `owner/action@<40 位 SHA> # vX.Y.Z` 引用，`make pin-check` 拒绝未固定的写法；本仓库自己构建的 `edgeweir-node:*` 镜像除外。升级时 tag 与 digest（或 SHA 与版本注释）一起改：

- 镜像：`docker buildx imagetools inspect <镜像>:<tag>` 输出的 `Digest` 就是多架构 index 的 digest（不要用单一平台的 digest）。
- Actions：`git ls-remote --tags https://github.com/<owner>/<action>` 找到版本 tag 对应的提交；带 `^{}` 的行是附注 tag 指向的提交，要用这一行的 SHA。

## 更新 edgeweir-openresty

源码版本都在 `packaging/openresty/sources.lock`（格式见文件头）。升级一个组件：

1. 从上游的发布页确认新版本，下载源码包与签名，改 `sources.lock` 里的版本、URL 与 SHA-256；签名密钥变化时把新公钥导出到 `keys/`（`gpg --armor --export-options export-minimal --export <指纹>`）并改指纹，指纹要能在上游的官方文档里核对。
2. 把 `epoch` 改成当天 0 点（UTC）的时间戳。包版本是 OpenResty 的版本加 `nfpm/edgeweir-openresty.yaml` 的 `release`（两个包共用）：OpenResty 升级时 `release` 回到 1，并改 `.goreleaser.yaml` 里 edgeweir-node 包依赖的最低版本；OpenResty 不变而包内容变化（其他组件升级、补丁、构建参数、打包）时 `release` 加一。
3. `make openresty-packages ARCH=arm64`（或 amd64）：构建会校验签名与许可证、检查链接与导出的符号，并用 `nginx -t` 加载 ModSecurity 与 CRS。再跑 `make e2e`。
4. CRS 变更时对照打包的 setup、规则、链式条件和数据文件，复核分类和受保护 ID，与控制面同步目录版本、能力及摘要。运行 `python3 packaging/openresty/test/waf-catalog.py "$CRS"` 从已验证的安装目录生成 Go 和 Lua 元数据。对比各分类 PL1–4 增量和保护清单后再接受差异。原生回归在隔离网络中运行，设置 `NG`、`MOD`、`CRS` 为 nginx、动态模块和 CRS 的绝对路径，`EDGEWEIR_WAF_DIR` 为独占的空目录。先用 `go test ./internal/render -run TestWAFCategoryFixture -count=1` 生成配置，再在只启用回环的 Linux 网络命名空间内执行 `python3 test/e2e/waf-categories.py`。
4. 可复现检查：`docker buildx build --no-cache` 重新构建一次 `packaging/openresty/Dockerfile` 的 `packages` 目标，`tree.sha256` 与包的 SHA-256 应当不变。

`Dockerfile` 与 `packaging/openresty/Dockerfile` 中 `# BEGIN openresty-build` 与 `# END openresty-build` 之间的阶段必须相同（`go test ./cmd/...` 检查）。

## Proto 契约与代码生成

节点和控制面之间唯一的契约是 protobuf，放在 `edgeweir/edgeweir` 仓库的 `proto/` 目录，以 git tag `proto/vX.Y.Z` 发布。本仓库从不复制 `.proto` 文件，生成的代码放在 `internal/gen/` 并提交到仓库。

升级到新的契约版本：

1. 在 `Makefile` 里把 `PROTO_TAG` 改成新 tag，例如 `proto/v0.1.1`。
2. 运行 `make proto`。默认输入是同级目录的检出：`../edgeweir/.git#tag=$(PROTO_TAG),subdir=proto`，需要先 `git -C ../edgeweir fetch --tags`。
3. 把 `internal/gen/` 和相关代码改动放在同一个 `feat(proto): ...` 提交里。

CI 会运行：

```bash
make proto-check PROTO_INPUT='https://github.com/marvinli001/edgeweir.git#tag=<tag>,subdir=proto'
```

如果已提交的生成代码过期，CI 失败。

生成器版本通过 `go.mod` 里的 `tool` 指令固定（`protoc-gen-go`、`protoc-gen-connect-go`），`buf.gen.yaml` 用 `go tool` 调用它们，所以生成器版本始终与运行时库一致。

## 测试

- 单元测试放在被测代码旁边。
- golden 文件（例如 `internal/render/testdata` 里的 `nginx.conf`）用 `go test ./internal/render -update` 重新生成，并在 diff 里逐行检查变化。
- `internal/configir/testdata/content_hash_vector.json` 是与控制面共享的内容哈希测试向量。除非控制面同步做了对应修改，否则不能改动。
- 不要跳过或削弱测试来让 CI 通过。

### 自定义规则试算对照

在 Linux 隔离环境中，准备已安装工作区依赖的控制面快照（含 `packages/rule-engine/test/replay-vectors.json` 和 `simulatePipeline`）。使用控制面要求的 Node.js 版本。先运行 `make build` 和 `make lua-test`，再运行 `make e2e-rule-replay CORE_DIR=/path/to/edgeweir`。只用合成数据，无需注册节点、访问控制台或提供密钥。

对照程序先检查 `test/lua/expression-vectors.json` 与控制面的二值向量一致。线上请求缺少某个头时，节点按空串比较。试算时样本缺失、未采集、截断或遮罩的值均为未知，只有明确记录的空串才能确定等于空串。历史 CRS 命中来自日志，试算不运行 ModSecurity。

控制面编译样本规则，节点在无外网的临时容器里从这份配置启动。试算前后比较修订、封禁、限速桶、缓存和源站计数。随后独立发出一条合成请求，将实际求值顺序、规则 ID、动作和匹配结果与试算对照。样本的编码路径在改写前已规范化，重复参数取首值，站点写入的请求头对后续全局规则可见。全局拦截返回 451，站点放行不执行，响应规则仍写入 `X-Result: denied`。最后以另一条请求确认源站可达。观测代码只加载到测试容器，容器退出后清除样本。

## 不可违反的原则

- 没有 phone-home，遥测默认关闭，没有授权或许可证校验。
- 节点私钥从不离开节点。
- 第三方依赖保持最少，目前只有 connect-go 和 protobuf-go。引入新依赖前先开 issue 讨论。
- `edgeweir/proto` 是两个仓库之间唯一的契约，不要绕过它私下约定格式。
- 安全问题通过 GitHub 私密安全公告报告，不开公开 issue，见 [SECURITY.md](SECURITY.md)。

## Pull Request

- 一个 PR 只做一件事，按逻辑拆成小提交。
- 描述里写清动机、改动内容和验证方式。
- CI 全部通过后再请求 review。

## CI 验收与制品复用

维护者可在 InstaBox 的独立、干净检出完成一次正式验收。需要 Python 3.11+、项目固定版本的 Node/Go、Docker Compose/Buildx、Skopeo；Core/Node 还需工作流固定版本的 Buf、GoReleaser、Syft，Linux 的 Node 包检查需要 libarchive-tools，Core 升级验收需 cosign。先配置隔离端口、项目名和测试服务，所有测试在共享机的锁下运行。不要在共享机执行不可信 fork 的代码。

```sh
flock /data/locks/heavy.lock python3 scripts/ci-verify.py run --directory .local/acceptance/final
```

`.github/acceptance.json` 定义必须完成的全部命令；任一命令、清理或源码检查失败都不会生成完整验收。记录包含精确提交和 Git tree、策略摘要、命令/日志摘要、测试结果摘要、时间和双架构候选镜像摘要。普通定向测试不能冒充该记录。Node 的正式二进制仍按发布 tag 干净构建，不把 snapshot 包直接当正式包。

获得发布授权后，由仓库所有者的 GitHub 身份上传验收记录：

```sh
python3 scripts/ci-verify.py publish --directory .local/acceptance/final
```

对带 Web 镜像的仓库，这一步也会将已验收的 OCI 候选上传到本仓库现有 GHCR 包的 `candidate-<完整提交>`，不会移动日期版本、latest 或 stable。所有者令牌须能写入 Git blob/commit status 和对应包；仓库/包可见性不会被修改。CI 只信任所有者签发的逐提交状态及其不可变证据 blob，核对源码、策略、完整范围和摘要，有效期按实际验收完成时间计算为 7 天，更新的 CI 失败会使旧结果失效。原始日志留在验收目录，只有摘要上传 GitHub。

`scope=auto` 按变更选择验收；未提供比较基准时保守执行完整范围。`scope=full` 强制重新验收，不复用旧记录。独立 `full-acceptance` 门槛才可用于发布，局部 CI 的绿色结果不可用于发布。制品缺失、过期或标签/架构/摘要不符时拒绝发布，不能凭一次成功构建代替验收。

公开仓库的正常 PR 仍在 GitHub 隔离 runner 检查。维护者若先在 InstaBox 验收，应冻结带 `[skip ci]` 的最终提交，推送后发布上述记录，再按需手动运行 CI/Release；这样不会在证据上传前抢先启动第二轮完整验收。不要以 `[skip ci]` 代替验收。需要完整重建时更新构建输入的固定版本并重新验收；Release 只晋级同一候选摘要，不重建镜像。

Node CI 用 Bake 一次构建 node、fake console、GeoIP 夹具，随后 E2E 使用 `--no-build`；未注册 404 的原断言保留在 E2E。发布在原生 amd64/arm64 runner 上用 `docker-bake.release.hcl` 同时导出 OpenResty 包、文件树与镜像，共用一份编译结果，再生成包 SBOM、签名和 provenance。不同架构分别保存缓存，不使用 QEMU 编译 C/C++。

原生发布缓存写入同一 GHCR 包的 `buildcache-amd64` / `buildcache-arm64`，可跨版本 tag 复用；GitHub 的 GHA 缓存不能跨不同 tag 读取，因此不把发布缓存仅存到 tag 作用域。CI 的非发布构建继续使用默认分支/PR 作用域的 GHA 缓存。
