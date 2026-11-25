# TitanGate 部署方案

SQLite 采用原生单文件部署。Docker 用于 PostgreSQL 等服务组件，不提供 SQLite 容器模式。管理后台默认使用 1488 端口。

## 已实现的原生 SQLite 方式

先按根目录 README 构建发行二进制，最终用户只需对应操作系统与 CPU 的可执行文件。Vue 页面和 SQLite 支持随二进制分发，不需要 Node.js、Rust、Docker 或独立数据库。

```sh
./titangate
```

访问 `http://127.0.0.1:1488`。管理员凭据保存在 `./titangate-data/.env`（`ADMIN_USERNAME` / `ADMIN_PASSWORD`，权限 0600）；首次启动未配置时随机生成并写入，普通日志不打印密码。忘记密码可用 `--reset-admin` 重置。

| 参数 | 默认值与作用 |
| --- | --- |
| `--data-dir` | `./titangate-data`，运行数据目录 |
| `--listen` | `127.0.0.1:1488`，管理后台监听 |
| `--proxy-bind` | `127.0.0.1`，项目代理监听接口 |
| `--public-host` | `127.0.0.1`，复制代理配置时使用的主机 |
| `--help` | 参数说明 |

项目 HTTP 端口池为 18080 至 18099，SOCKS5 为 19080 至 19099。每个项目预留一组端口，停止后保留。HTTP 入口也支持 HTTPS CONNECT；SOCKS5 首期支持 TCP CONNECT。端口池配置界面后续提供。

单文件指发行一个程序，运行数据仍独立保存：

```text
titangate-data/
├── db/titangate.sqlite
├── captures/
├── keys/master.key
└── .env                      # 管理员账密与数据库选择（0600）
```

保持数据目录不变即可恢复项目、代理密码和历史记录。已有数据库但主密钥缺失时拒绝启动，必须恢复原密钥。改变工作目录时建议明确传入绝对路径的 `--data-dir`，避免意外初始化新实例。

SQLite 使用 WAL、本地持久磁盘和短事务。当前为单应用实例设计，不在网络共享文件系统运行，也不让多个进程共享数据库目录。[SQLite WAL](https://sqlite.org/wal.html)

## 远程接入

管理监听、代理监听和复制地址分别配置。`--public-host` 不会改变监听接口或网络规则。远程使用需明确配置接口和可达地址，复制内容不得使用 `0.0.0.0`。

当前管理与代理认证链路使用明文传输，部署在本机或可信网络，远程管理和代理接入通过安全隧道保护。HTTPS 目标的 TLS 不保护隧道建立前的代理认证。直接 TLS 接入属于后续任务。

## PostgreSQL 与 Docker 后续实施

应用保持单文件运行，同时允许连接由 Docker Compose 启动的 PostgreSQL。后续也可提供应用与 PostgreSQL 一起容器化的标准部署。SQLite 容器不在交付范围内。

| 服务 | 端口与持久化 |
| --- | --- |
| TitanGate 原生或可选应用容器 | 1488 后台、HTTP 和 SOCKS5 固定端口池 |
| PostgreSQL 容器 | 原生应用访问时发布到宿主回环接口；与应用同 Compose 网络时不发布宿主端口 |
| ClickHouse 后续可选 | 配置流量索引后端及回填后启用 |
| S3 兼容对象存储后续可选 | 通过存储适配器替换正文文件后端 |

PostgreSQL 模式需要独立 schema 迁移和查询适配。改变连接串不会自动搬迁历史数据；连接失败不能自动回退 SQLite。数据库账号密码由初始化流程生成或显式配置，不使用固定弱密码。

可选应用容器需要内置前端资源、固定版本镜像、持久化数据与密钥目录，以及数据库就绪检查。Compose 容器端口池需要预发布，扩池需修改配置并重建容器。[Docker 端口发布](https://docs.docker.com/engine/network/port-publishing/)、[启动依赖](https://docs.docker.com/compose/how-tos/startup-order/)

## 备份和恢复

当前使用停机备份：停止应用后，备份整个数据目录，包括数据库相关文件、正文、主密钥与初始化信息。恢复到同版本程序后，验证登录、复制原凭据、历史正文和监听恢复。不要在运行时仅复制 SQLite 主文件而忽略 WAL。[SQLite 备份](https://sqlite.org/backup.html)

后续提供封存正文段与数据库快照协调的备份工具，支持 PostgreSQL 备份、CA 密钥和升级恢复。在线数据库快照本身不等于完整流量备份。
