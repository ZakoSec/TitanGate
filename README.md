# TitanGate

Rust + Vue 渗透测试流量代理网关。管理后台默认地址为 `http://127.0.0.1:1488`。

当前开发版支持 SQLite 原生单文件运行、PostgreSQL 存储模式、管理员登录、创建代理项目、项目启停、独立账号密码、复制连接信息、HTTP 转发、HTTPS CONNECT 隧道、HTTPS MITM 解密、SOCKS5 TCP 转发和流量详情。项目支持创建后编辑（名称/端口/用户名/密码/解密开关，运行中自动重启监听）与删除（连带清理流量和报文正文）。代理端口经首字节嗅探同时接受 HTTP(S) 代理与 SOCKS5。管理后台为深色控制台风格（侧栏可折叠）：历史流量支持关键词、方法、状态码、状态筛选与分页，报文查看器带语法高亮，可将请求送入重放器编辑后重新发送，结果写回历史。前端资源内嵌二进制，不依赖 CDN。

## 构建与运行

开发机器需要 Node.js、npm、Rust 和 C 编译工具。先构建页面，再构建后端：

```sh
npm --prefix web ci
npm --prefix web run build
cargo build --release --locked
./target/release/titangate
```

最终用户只需对应系统架构的 `titangate` 可执行文件，无需 Node.js、Rust、Docker 或独立 SQLite 服务。当前构建工作在 macOS 上验证，其他系统发行验证列入后续任务。发布构建会将 `web/dist` 编译进二进制；修改前端后需重新构建二进制。

管理员账号密码只保存在数据目录的 `.env`（Unix 权限 0600）：首次启动若未配置则随机生成并写入，之后按 `.env` 生效。忘记密码或升级后凭据不一致时，可用 `--reset-admin` 按 `.env` 重置。密码不会输出到普通日志，请保护整个数据目录。

```sh
./target/release/titangate --data-dir ./my-data --listen 127.0.0.1:1488
# 忘记管理员密码：按 .env 中的 ADMIN_USERNAME / ADMIN_PASSWORD 重置
./target/release/titangate --reset-admin
```

代理默认监听 `0.0.0.0`（可经 `--proxy-bind` 调整全局默认），每个项目还可在新建/编辑时单独指定监听地址（留空跟随全局）。代理端口均有账号密码认证，但对外暴露时请确认网络可达范围，并仅通过可信网络或安全隧道使用。`--listen` 单独控制管理后台（仍默认 127.0.0.1），`--public-host` 只决定复制地址。

### 数据库选择

默认使用数据目录内的 SQLite 单文件。数据库优先级：`--database` 启动参数 > 数据目录 `.env` 的 `DATABASE_URL` > 数据目录默认 SQLite。启动时连接失败会直接报错退出，不会自动切换数据库：

```sh
# PostgreSQL 模式（抓包正文保存在数据库，密钥与 CA 保存在 --data-dir 本地目录）
./target/release/titangate --database postgres://user:pass@db-host:5432/titangate --data-dir ./my-data

# 指定 SQLite 文件路径
./target/release/titangate --database /var/lib/titangate/titangate.sqlite
```

### .env 配置

数据目录内的 `.env`（首次可手工创建）管理默认账号与数据库选择：

```sh
# titangate-data/.env
ADMIN_USERNAME=admin          # 默认管理员用户名（首次引导与切换空库时生效）
ADMIN_PASSWORD=your-password  # 缺省随机生成并写回 .env
DATABASE_URL=                 # 空=数据目录默认 SQLite；SQLite 路径；postgres://…
```

`.env` 仅在对应项未由启动参数指定时生效；已初始化数据库中的管理员密码以库内哈希为准，可用 `--reset-admin` 用 `.env` 凭据重置。旧版本写在 `bootstrap/admin.txt` 的凭据会在启动时自动迁入 `.env` 并删除旧文件。

### 管理后台在线切换数据库

顶栏「🗄 存储」可在 SQLite 与 PostgreSQL 间在线切换：SQLite 可新建（填新路径，必须位于数据目录内）或切回既有库；PG 填连接串即可，配置会写回 `.env`。切换流程：自动停止全部代理（页面明确提示会中断流量）→ 连接并迁移目标库 → 校验主密钥一致性（拒绝接管其他实例写入的库）→ 空库自动重建管理员（凭据取 `.env`，未配置密码时才随机生成并在页面展示）→ 恢复期望运行的项目。登录会话采用 JWT（签名密钥由数据目录 master.key 派生，不落库），**切换数据库后登录保持有效、无需重新登录**；启动参数 `--database` 显式指定数据库时切换不落盘，重启后恢复。

两种模式共用一套版本化迁移（`schema_migrations` 表，SQLite/PostgreSQL 脚本分开维护，迁移幂等、中断后可安全重跑）；旧版本升级时自动识别既有 SQLite 库，补齐缺列后记录基线版本，账号、项目与凭据不受影响。PostgreSQL 模式下抓包正文保存在数据库，主密钥与 CA 保存在 `--data-dir`，数据库和数据目录需一并备份。**当前设计为单实例运行**：密钥和 CA 在本地数据目录，多进程不应共享同一数据库（共享会导致状态互相覆盖、凭据无法解密）。`/health` 接口返回当前使用的数据库类型、目标地址（密码打码）与是否被启动参数锁定。

每个项目占用一个持久端口，同时服务 HTTP/HTTPS 代理与 SOCKS5（首字节嗅探分流），默认从 18080–18099 自动分配，创建时也可自定义端口、监听地址、接入地址、用户名与密码。接入地址决定「连接配置」中复制给工具的代理主机（IP/域名），留空跟随全局 `--public-host`；实际监听地址由监听地址/`--proxy-bind` 决定，两者相互独立。连接配置弹窗提供「复制提示词」：一段可直接粘贴给终端 Agent 的环境变量配置与验证说明。默认可自动分配 20 个项目，自定义端口不受此限。创建后点击启动，复制含认证的代理地址供工具使用。停止会关闭监听和活动连接，应用重启会恢复期望运行的项目。从旧版本升级时，原有项目独立的 SOCKS5 端口不再监听，请改用其 HTTP 端口接入 SOCKS5。

## 当前能力边界

HTTPS 解密默认开启（新项目自动开启，可在项目页头开关）：由网关根证书（首次启动生成于 `keys/`，管理台右上角可下载并查看指纹）动态签发站点证书进行 MITM，解密后的请求与响应按普通流量记录并可重放；解密场景下的 CONNECT 隧道包装行不会进入流量列表，仅展示内层真实请求。客户端需先导入并信任该 CA（macOS 钥匙串 / Windows 证书存储 / Firefox / `curl --cacert`）。网关对上游仍做正常证书校验，自签上游会记为 502 并保留已解密请求；CONNECT 内按 TLS 处理，`--proxytunnel` 之类在 CONNECT 里跑明文 HTTP 的用法在解密模式下不可用，关闭解密后恢复纯隧道（此时 CONNECT 行保留，作为加密流量的唯一记录）。SOCKS5 目前只记录连接信息。HTTP 报文正文（每方向最多保留 1 MiB）随流量行存入数据库 bodies 表（原始字节，SQLite BLOB / PostgreSQL BYTEA），flows 表只保存检索元数据；实际转发使用流式处理，存储不影响转发。旧版 `captures/` 文件导入已移除：启动不再创建、扫描或处理该目录，报文统一从数据库读取；尚未迁移的旧实例需先使用 v0.1.1 完成导入再升级。已实现每项目 2 万条记录的保留目标，写入后分批清理（每批最多删除 512 条）；按时间与磁盘容量配置策略仍待完善。历史流量页支持筛选、分页与实时刷新（WebSocket 服务端推送，翻页时固定快照防止行错位，断线自动重连），重放仅支持已完成且完整保存的 HTTP 请求。

采集队列按实例管理，最多 8192 条且报文及检索字段合计最多 64 MiB；单批最多 128 条、合计最多 8 MiB（超出单批字节预算的单条记录单独处理）。该预算不包含活动连接缓冲、批次及 SQL 参数副本。队列满时丢弃最旧待写记录，数据库写入失败保留批次并在后续周期重试；已登录的 `/health` 返回 `capture.pending`、`pending_bytes`、`dropped` 和 `write_failures`。WebSocket 事件在提交成功后发送。切库与删除前处理待写数据，Ctrl+C / SIGTERM 退出时停止代理并排空队列；强杀或断电仍可能丢失未落库数据。

HTTP 与重放响应正文按原始字节保存，详情 API 的 `request_base64` / `response_base64` 提供无损报文数据，`request` / `response` 仍供文本预览；报文头经过认证头移除、换行规范化或重建，不承诺线上的完整原始报文。`request_truncated` / `response_truncated` 分别标明双向保存上限截断，`truncated` 表示任一方向截断。非 UTF-8 请求会被文本重放器拒绝，避免将预览中的替换字符发送到目标。升级会自动添加第 6 版迁移；旧版已损失的二进制字节无法恢复，旧记录也无法补推双向截断标记。

前端编辑项目时保留监听地址和接入地址的项目级配置，留空继续跟随全局；暂停刷新仅影响列表，后台继续采集，恢复时立即加载最新数据。详情切换/关闭会取消旧请求，截断与非 UTF-8 提示按请求/响应分别展示。cURL 导出仅支持已完成且请求完整的文本 HTTP 流量，自动移除长度、逐跳及代理认证头。登录失效后返回登录页，重新登录会尝试恢复原先选中的项目。

用户管理与多人协作暂缓（需要时另行立项）。强制首次改密、凭据重置、PostgreSQL 流量索引时间分区、Docker 服务配置尚待实现。

## 验证

```sh
npm --prefix web test
# 可选：构建前端后运行无头 Chrome 回归（测试使用隔离的本地 API 夹具）
# CHROME_BIN=/path/to/chrome npm --prefix web run test:browser
cargo fmt --check
cargo check --locked
python3 tests/smoke.py
# 使用开发构建验证：TITANGATE_TEST_BINARY="$PWD/target/debug/titangate" python3 tests/smoke.py
```

集成验证启动本地临时实例和 HTTP 测试服务，使用 21488 管理端口及默认代理端口池，需要这些端口空闲。测试覆盖认证、HTTP、CONNECT、SOCKS5、正文查看、停止重启和数据持久化，并验证二进制保真、双向截断、重放、切库/删除/退出时排空与切库失败恢复。设置 `TITANGATE_TEST_DATABASE` 环境变量可让同一套用例改跑 PostgreSQL（例如指向本机 Docker 中的 PostgreSQL 实例）。

## 方案

- [产品与架构方案](docs/architecture.md)
- [开发任务与后续规划](docs/roadmap.md)
- [部署方案](docs/deployment.md)
