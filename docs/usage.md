# TitanGate 使用指南

[返回项目首页](../README.md)

## 配置

### 启动参数

以下示例假设已将可执行文件命名为 `titangate`。

| 参数 | 默认值 | 用途 |
| --- | --- | --- |
| `--listen` | `127.0.0.1:1488` | 管理页面与 API 的监听地址 |
| `--data-dir` | `titangate-data` | 配置、SQLite 数据库及密钥目录 |
| `--proxy-bind` | `0.0.0.0` | 项目代理的默认监听地址，可由项目配置覆盖 |
| `--public-host` | `127.0.0.1` | 复制代理配置时使用的默认主机，可由项目接入地址覆盖 |
| `--database` | 未指定 | 显式选择 SQLite 路径或 PostgreSQL 连接串 |
| `--reset-admin` | 关闭 | 按数据目录 `.env` 重置管理员密码，并使旧登录令牌失效 |
| `--help` | — | 查看参数说明 |

管理后台监听、代理监听和复制地址分别配置。`--public-host` 不会改变实际监听地址，`0.0.0.0` 也不应作为客户端连接目标。

```sh
# 本机调试：管理与代理仅允许本机接入
./titangate --data-dir ./titangate-data --proxy-bind 127.0.0.1

# 可信网络接入：以实际可达地址替换 192.168.1.10
./titangate --data-dir ./titangate-data \
  --proxy-bind 0.0.0.0 --public-host 192.168.1.10
```

代理默认要求账号密码。HTTP 代理认证与 SOCKS5 用户名密码认证不提供客户端到网关的链路加密；远程接入应使用可信网络或安全隧道。访问 HTTPS 目标并不等于代理凭据受到 TLS 保护。

### 数据目录与 `.env`

默认 SQLite 模式的数据布局：

```text
titangate-data/
├── .env                  # 管理员凭据、数据库选择
├── db/
│   └── titangate.sqlite   # 项目、流量索引与报文正文
└── keys/
    ├── master.key        # 代理凭据加密主密钥
    ├── jwt-epoch         # 登录令牌密钥派生参数
    ├── ca.pem            # 根证书，可分发给测试客户端
    └── ca-key.pem        # CA 私钥
```

SQLite 运行期间还可能生成 WAL 等辅助文件。PostgreSQL 模式下，业务数据与报文正文均在 PostgreSQL 中，`.env` 和 `keys/` 仍保存在本地数据目录。

可在首次启动前创建 `.env`，注释放在独立行：

```dotenv
# 首次初始化或 --reset-admin 时使用
ADMIN_USERNAME=admin
ADMIN_PASSWORD=replace-with-your-password

# 留空使用数据目录内的默认 SQLite
DATABASE_URL=
```

已初始化数据库中的管理员密码以库内哈希为准。修改 `.env` 后，需停止原进程，再用相同数据目录执行重置：

```sh
./titangate --data-dir ./titangate-data --reset-admin
```

重置后旧登录令牌失效；该命令重置账号后会继续启动服务。

### 数据库选择与在线切换

选择优先级：**`--database` > 数据目录 `.env` 中的 `DATABASE_URL` > 默认 SQLite**。

```sh
# SQLite 自定义路径：必须位于 --data-dir 内，以下相对路径基于数据目录解析
./titangate --data-dir ./titangate-data --database db/testing.sqlite

# PostgreSQL：需先准备可连接的数据库
./titangate --data-dir ./titangate-data \
  --database 'postgres://USER:PASSWORD@127.0.0.1:5432/titangate'
```

数据库连接失败会报错退出。对于 `.env` 中因目录搬迁而越界的普通 SQLite 路径，启动会告警并尝试映射数据目录内的同名库，找不到时回退默认 SQLite；显式 `--database` 越界路径则拒绝启动。

管理后台顶栏「存储」支持在线切换：停止代理与活动连接、处理待写流量、连接并迁移目标库、校验实例归属，然后恢复目标库中期望运行的项目。切换期间连接会中断，JWT 登录会话保持有效。

- 切换选择已有数据库或初始化空库，**不会搬迁原库的数据**。
- 未指定 `--database` 时，选择写入 `.env`；指定该参数时，切换仅对当前进程有效。
- 空库使用 `.env` 初始化管理员；目标库连接或校验失败时，恢复原来运行的代理。
- 当前为单实例设计，多进程不应共享同一数据库。数据库和本地密钥需配套使用。

## 流量查看与能力边界

### 搜索与刷新

搜索框支持字段表达式及 `&&`、`||`、`!`：

| 表达式 | 检索范围 |
| --- | --- |
| `u"/api/login"` | URL |
| `t"后台"` | 页面标题 |
| `h"authorization"` | 请求或响应头 |
| `b"keyword"` | 已保存的正文检索前缀 |
| `m"POST" && s"2xx"` | 方法与状态码 |
| `u"/api/" && !s"404"` | 排除指定状态码 |

标题、头部和正文搜索基于保存的检索前缀，并非全报文全文检索。也可使用方法、状态码和流量状态筛选。

流量通知在数据库提交后通过 WebSocket 推送。翻页时固定快照以减少新增流量导致的行错位；「暂停刷新」仅冻结列表，后台继续采集，恢复时立即加载最新数据。

### 协议、正文与重放

- HTTP 与 SOCKS5 接入均支持 HTTP/1.1 报文采集；SOCKS5 明文 HTTP 自动解析，TLS 在项目开启解密后使用实例 CA 解密，客户端需信任该 CA。
- 其他 TCP 协议和关闭解密的 TLS 仍透传，仅显示连接信息；识别有时间及长度上限，未识别的连接继续透传。
- HTTP 转发与 HTTPS MITM 以 HTTP/1.1 为基线；HTTP/2 专用目标、HTTP/3、SOCKS5 UDP 和 WebSocket 消息解析尚未支持。
- 网关对上游执行正常 TLS 证书校验；自签上游可能产生 502。客户端证书固定等场景可能无法解密。
- 解密模式将 CONNECT 内层按 TLS 处理；需要在 CONNECT 内运行明文 HTTP 时，应关闭解密。
- 请求与响应正文每方向最多保存 **1 MiB**，超限部分继续转发，并分别标记保存截断。
- 正文按字节保存；报文头可能经过认证头移除、换行规范化或重建，不承诺完整线上报文的字节保真。
- 详情 API 的 `request_base64` / `response_base64` 提供所保存报文的字节数据；文本预览中的替换字符不代表原始字节。
- 重放器支持已完成且完整保存的 UTF-8 HTTP 请求；隧道、截断和非 UTF-8 请求不支持文本重放。重放结果写入历史并保留来源关联。
- cURL 导出要求请求完整且可表示为文本，自动移除长度、逐跳和代理认证头；响应侧截断不影响完整请求的 cURL 导出。

### 容量与可靠性

采集使用实例级有界队列：最多 8192 条，报文及检索字段合计预算为 64 MiB；单批最多 128 条，目标字节预算为 8 MiB，超出单批预算的单条记录单独处理。预算不包含活动连接、批次及 SQL 参数副本。

队列满时丢弃最旧待写记录；数据库写入失败时保留批次并在后续周期重试。已登录的 `/health` 返回队列待写条数、待写字节数、丢弃计数和写入失败计数。

每项目保留目标为 **2 万条流量**，写入后分批清理，每次最多删除 512 条。当前尚无可配置的保留时间、磁盘配额或完整采集保证。Ctrl+C / SIGTERM 退出时会停止代理并处理待写数据；强杀或断电仍可能丢失尚未落库的记录。

## 升级与备份

### 升级至 v0.1.2

**v0.1.2 已移除历史抓包文件导入逻辑。** 启动不再创建、扫描、导入或清理 `captures/`。

- 已完成迁移：数据库中的历史流量继续可读，沿用原数据目录即可。
- 尚有旧文件需要导入：先使用 [v0.1.1](https://github.com/ZakoSec/TitanGate/releases/tag/v0.1.1) 和对应数据库完成迁移，再升级。
- 曾使用独立 SOCKS5 端口的旧项目：客户端改用该项目的 HTTP 端口。

数据库结构仍会自动执行版本化迁移；移除的是旧抓包文件导入，不是 schema 迁移。旧版保存时已损失的二进制字节无法恢复。

### 备份与恢复

建议采用停机一致备份：正常停止进程后，SQLite 模式备份整个数据目录；PostgreSQL 模式同时备份数据库和本地数据目录。恢复时配套恢复数据库、`.env`、主密钥和 CA，并显式指定原数据目录。

主密钥用于解密项目凭据，CA 私钥用于沿用客户端已信任的根证书；只备份数据库不足以恢复完整实例。已有加密数据而主密钥缺失时，程序会拒绝启动。

## 开发与验证

### 从源码构建

需要 Rust 工具链、Node.js / npm 及 C 编译工具；CI 使用 Node.js 22 与 Rust stable。

```sh
git clone https://github.com/ZakoSec/TitanGate.git
cd TitanGate
npm --prefix web ci
npm --prefix web run build
cargo build --release --locked
./target/release/titangate --data-dir ./titangate-data --proxy-bind 127.0.0.1
```

`web/dist` 会在 Rust 编译时内嵌到二进制。修改前端后，需先重新构建前端，再重新构建后端，才会更新单文件版本中的页面。

### 本地前端开发

后端运行在 `127.0.0.1:1488` 时，另开终端启动 Vite：

```sh
npm --prefix web run dev
```

访问 http://127.0.0.1:5173；开发服务将 `/api`、WebSocket 和 `/health` 转发到后端。

### 测试

```sh
npm --prefix web test
cargo fmt --check
cargo check --locked
cargo test --locked

# 冒烟默认使用 target/release/titangate，需先构建发布版
python3 tests/smoke.py

# 或指定开发构建
# TITANGATE_TEST_BINARY="$PWD/target/debug/titangate" python3 tests/smoke.py

# 可选：构建前端后，使用本地 Chrome/Chromium 运行隔离浏览器回归
# CHROME_BIN=/path/to/chrome npm --prefix web run test:browser
```

冒烟测试使用临时数据目录和本地 HTTP / HTTPS 夹具，覆盖认证、代理、MITM、正文、重放、实时通知、启停、重启、切库与数据库升级。需空闲端口包括 `21488`、`21487`、`21486`、`18222–18225`、`18350`、`18370–18371`、`18441` 及夹具的临时端口；避免与调试项目冲突。

可设置 `TITANGATE_TEST_DATABASE`，让相关用例连接 PostgreSQL；应使用专用测试数据库。CI 当前运行 SQLite 冒烟；无头浏览器回归通过隔离 API 夹具执行，不操作现有调试数据。

### CI 与发行

- 推送 `main`、`dev/**` 或提交 PR：执行格式、编译、单元测试、前端测试、构建与 SQLite 冒烟。
- 推送 `v*` 标签：构建三个平台的二进制，生成 `SHA256SUMS`，创建 GitHub Release。
- 发布工作流支持指定已有标签手动重试构建。

## 项目结构与后续规划

```text
src/
├── main.rs         # 启动与资源内嵌
├── api/            # 登录、项目、流量、存储切换接口
├── proxy/          # 多协议入口、转发、MITM、采集队列
├── store.rs        # 双数据库适配与 schema 迁移
├── history.rs      # 历史检索与请求重放
├── state.rs        # 共享状态、会话与凭据加密
├── mitm.rs         # 实例 CA 与站点证书
└── rawhead.rs      # 请求头原文采集
web/                # Vue 管理页面与前端回归
tests/              # 后端集成冒烟
.github/workflows/  # CI 与发布
```

近期方向包括可配置保留与配额、连接资源限制、流量导出、发行与部署完善。用户管理与多人协作暂缓；HTTP/2 解密、更多协议和多节点调度属于后续扩展。

- [产品与架构方案](architecture.md)：完整设计，部分内容属于规划。
- [开发任务与后续规划](roadmap.md)：阶段任务与验收清单。
- [部署方案](deployment.md)：部署设计；现有行为以本 README 和代码为准。

