# TitanGate

[![CI](https://github.com/ZakoSec/TitanGate/actions/workflows/ci.yml/badge.svg)](https://github.com/ZakoSec/TitanGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ZakoSec/TitanGate)](https://github.com/ZakoSec/TitanGate/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Rust + Vue 3 构建的安全测试流量代理网关。按项目管理代理入口、凭据和流量，支持 HTTPS 解密、报文检索与请求重放。

**单个可执行文件，内嵌管理页面，默认 SQLite，运行无需 Node.js 或 Docker。**

## 界面预览

![TitanGate 控制台](docs/TitanGate.png)

## 功能

- **项目隔离**：独立端口与账号密码，支持编辑、启停和重启恢复。
- **多协议接入**：同一端口支持 HTTP、HTTPS CONNECT 与 SOCKS5 TCP；SOCKS5 内层 HTTP 也可查看报文。
- **HTTPS 解密**：独立 CA、动态证书签发、HTTP/1.1 请求响应采集。
- **流量复核**：实时列表、多维搜索、报文查看、文本请求重放与 cURL 导出。
- **工具接入**：复制代理配置、环境变量说明及 Agent 接入提示词。
- **双数据库**：SQLite / PostgreSQL，正文入库，支持后台在线切换。

## 快速开始

从 [Releases](https://github.com/ZakoSec/TitanGate/releases) 下载对应平台文件，校验和见同版本 `SHA256SUMS`。

| 平台 | 文件 |
| --- | --- |
| Windows x64 | `titangate-windows-amd64.zip` |
| Linux x86_64 | `titangate-linux-amd64.tar.gz` |
| Linux ARM64 | `titangate-linux-arm64.tar.gz` |
| macOS Apple Silicon | `titangate-macos-arm64.tar.gz` |

Windows x64 在 PowerShell 中解压并启动：

```powershell
Expand-Archive ./titangate-windows-amd64.zip -DestinationPath ./titangate
cd ./titangate
.\titangate.exe --data-dir ./titangate-data --proxy-bind 127.0.0.1
```

Linux 和 macOS 使用对应平台的包名，以下以 Linux x86_64 为例：

```sh
tar -xzf titangate-linux-amd64.tar.gz
./titangate --data-dir ./titangate-data --proxy-bind 127.0.0.1
```

过渡版本也提供原文件名的 Linux 和 macOS 可执行文件，已有下载脚本可继续使用。

1. 打开 **http://127.0.0.1:1488**，使用 `titangate-data/.env` 中的管理员凭据登录。
2. 新建并启动项目，在「连接配置」中复制代理 URL。
3. 配置测试工具，即可在页面查看流量。项目默认从 `18080–18099` 分配端口，也可自定义。
4. HTTPS 解密默认开启，使用前从「CA 证书」下载并导入客户端信任；关闭解密则转为纯隧道。

代理验证示例，实际地址与凭据以页面复制的内容为准：

```sh
curl --noproxy '' \
  --proxy 'http://USER:PASSWORD@127.0.0.1:18080' \
  http://example.com/
```

## 常用配置

| 参数 | 默认值 / 作用 |
| --- | --- |
| `--listen` | `127.0.0.1:1488`，管理页面与 API |
| `--data-dir` | `titangate-data`，数据库、配置与密钥目录 |
| `--proxy-bind` | `0.0.0.0`，代理默认监听地址；本机调试建议 `127.0.0.1` |
| `--public-host` | `127.0.0.1`，复制配置时使用的接入主机 |
| `--database` | 数据目录内的 SQLite 路径或 PostgreSQL 连接串 |
| `--reset-admin` | 按数据目录 `.env` 重置管理员凭据 |

项目可单独覆盖监听地址与接入地址。远程代理接入应使用可信网络或安全隧道，代理认证本身不提供链路加密。

## 开发

需要 Rust stable、Node.js / npm 和 C 编译工具；CI 使用 Node.js 22。

```sh
npm --prefix web ci
npm --prefix web run build
cargo build --release --locked
./target/release/titangate --proxy-bind 127.0.0.1
```

修改前端后需重新构建前端与后端；前端热更新可运行 `npm --prefix web run dev`，访问 `http://127.0.0.1:5173`，并保持后端运行在 `1488`。

## 使用须知

- 每方向正文最多保存 **1 MiB**，超限仍继续转发；每项目流量保留目标为 **2 万条**。
- SOCKS5 自动解析明文 HTTP，开启解密并信任 CA 后可查看 HTTPS 报文；其他 TCP 协议与未解密 TLS/CONNECT 仅记录连接信息。HTTP/2 解密、HTTP/3、SOCKS5 UDP 暂未支持。
- 当前为单实例设计；备份时需配套保留数据库、`.env`、主密钥与 CA。
- **v0.1.2 起不再导入旧 `captures/` 文件**。尚未迁移的实例须先用 [v0.1.1](https://github.com/ZakoSec/TitanGate/releases/tag/v0.1.1) 完成导入再升级。

## 文档

[使用与测试指南](docs/usage.md) · [架构设计](docs/architecture.md) · [开发规划](docs/roadmap.md) · [部署方案](docs/deployment.md)

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。版权与声明见 [NOTICE](NOTICE)，第三方依赖遵循各自的许可证。
