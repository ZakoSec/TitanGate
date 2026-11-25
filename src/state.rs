// 全局共享状态与横切工具：App 装配、API 错误、会话鉴权、凭据加密与时间工具。
// 下方的 pub(crate) use 兼作共享 prelude：兄弟模块经 crate 根的 pub(crate) use state::* 引用这些公共依赖。
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use sqlx::Error as SqlxError;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) use crate::store::{flow_json, Backend, Db, FlowRow, ProjectRow, ReplayRow, Val};
pub(crate) use anyhow::{Context, Result};
pub(crate) use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
pub(crate) use base64::{engine::general_purpose::STANDARD, Engine};
pub(crate) use futures_util::StreamExt;
pub(crate) use rand::{rngs::OsRng, RngCore};
pub(crate) use serde::Deserialize;
pub(crate) use serde_json::{json, Value};
pub(crate) use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Instant};
pub(crate) use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, RwLock},
    task::JoinHandle,
};

pub(crate) struct App {
    // 当前数据库连接池：运行时可在「存储切换」中被整体替换（先停全部代理再换）。
    pub(crate) db: RwLock<Db>,
    // 当前数据库选择原文：空串=数据目录默认 SQLite；路径=SQLite 文件；postgres://…=PG。
    pub(crate) db_target: std::sync::Mutex<String>,
    // 启动参数 --database 显式指定时为 true：切换仅本次运行有效，不写入 .env。
    pub(crate) database_locked: bool,
    pub(crate) dir: PathBuf,
    pub(crate) key: [u8; 32],
    // 登录令牌（JWT）签名密钥：由 master.key 派生，不落库；切换数据库后既有登录保持有效。
    pub(crate) jwt_key: [u8; 32],
    pub(crate) host: String,
    pub(crate) bind: String,
    pub(crate) runs: Mutex<HashMap<String, Vec<JoinHandle<()>>>>,
    pub(crate) client: reqwest::Client,
    pub(crate) mitm: crate::mitm::Mitm,
    pub(crate) admin_port: u16,
    // 流量事件广播：(项目 ID, 流量摘要 JSON)，WebSocket 订阅端按项目过滤后推送前端。
    pub(crate) hub: tokio::sync::broadcast::Sender<(String, Value)>,
}
// 展示用数据库地址：默认库展开为完整路径；PG 连接串中的密码打码。
pub(crate) fn display_target(raw: &str, data_dir: &std::path::Path) -> String {
    if raw.is_empty() {
        return data_dir.join("db/titangate.sqlite").display().to_string();
    }
    if let Some(scheme_end) = raw.find("://") {
        let rest = &raw[scheme_end + 3..];
        if let Some(at) = rest.find('@') {
            if let Some(colon) = rest[..at].find(':') {
                return format!("{}***{}", &raw[..scheme_end + 3 + colon + 1], &rest[at..]);
            }
        }
    }
    raw.to_string()
}
pub(crate) type Shared = Arc<App>;
pub(crate) type ApiResult = std::result::Result<Json<Value>, ApiError>;
pub(crate) struct ApiError(pub(crate) StatusCode, pub(crate) String);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        eprintln!("operation failed: {e:#}");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "操作失败，请检查服务端状态".into(),
        )
    }
}
impl From<SqlxError> for ApiError {
    fn from(e: SqlxError) -> Self {
        anyhow::Error::from(e).into()
    }
}
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
pub(crate) fn secret() -> String {
    let mut b = [0; 24];
    OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
pub(crate) fn encrypt(a: &App, p: &str) -> Result<String> {
    let mut n = [0; 24];
    OsRng.fill_bytes(&mut n);
    let c = XChaCha20Poly1305::new((&a.key).into())
        .encrypt(XNonce::from_slice(&n), p.as_bytes())
        .map_err(|_| anyhow::anyhow!("encryption"))?;
    Ok(format!("{}:{}", STANDARD.encode(n), STANDARD.encode(c)))
}
pub(crate) fn decrypt(a: &App, p: &str) -> Result<String> {
    let (n, c) = p.split_once(':').context("ciphertext")?;
    let n = STANDARD.decode(n)?;
    anyhow::ensure!(n.len() == 24, "nonce");
    let bytes = XChaCha20Poly1305::new((&a.key).into())
        .decrypt(XNonce::from_slice(&n), STANDARD.decode(c)?.as_ref())
        .map_err(|_| anyhow::anyhow!("decryption"))?;
    Ok(String::from_utf8(bytes)?)
}
// —— 登录令牌（JWT，HS256）—— //
// 会话不落库：签名密钥由 master.key 经 HKDF 派生，切换数据库后既有登录保持有效。
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SessionClaims {
    pub(crate) sub: String, // username
    pub(crate) exp: i64,
}
// 从 master.key 派生独立的令牌签名密钥（域分隔，不复用加密密钥）。
pub(crate) fn derive_jwt_key(master: &[u8; 32]) -> [u8; 32] {
    let mut okm = [0u8; 32];
    ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, master)
        .expand(&[b"titangate/session/jwt"], ring::hkdf::HKDF_SHA256)
        .expect("hkdf")
        .fill(&mut okm)
        .expect("hkdf");
    okm
}
pub(crate) fn sign_session(a: &App, username: &str) -> Result<String> {
    let claims = SessionClaims {
        sub: username.to_string(),
        exp: now() + 86400,
    };
    let header = jsonwebtoken::Header::default(); // HS256
    let key = jsonwebtoken::EncodingKey::from_secret(&a.jwt_key);
    Ok(jsonwebtoken::encode(&header, &claims, &key)?)
}
// 验签并取出用户名；纯凭据校验不查库（TTL 24h，边缘情况见设计说明）。
pub(crate) fn verify_session(a: &App, token: &str) -> Result<String> {
    let key = jsonwebtoken::DecodingKey::from_secret(&a.jwt_key);
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_exp = true;
    validation.leeway = 0;
    let data = jsonwebtoken::decode::<SessionClaims>(token, &key, &validation)?;
    Ok(data.claims.sub)
}
pub(crate) async fn auth(a: &App, h: &HeaderMap) -> Result<String, ApiError> {
    let token = h
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.split(';')
                .find_map(|c| c.trim().strip_prefix("tg_session="))
        })
        .unwrap_or("");
    verify_session(a, token).map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "请先登录".into()))
}
pub(crate) async fn owned(a: &App, h: &HeaderMap, id: &str) -> Result<(), ApiError> {
    let owner = auth(a, h).await?;
    let exists: Option<(String,)> =
        a.db.read()
            .await
            .fetch_optional(
                "SELECT id FROM projects WHERE id=? AND owner=?",
                &[Val::s(id), Val::s(owner)],
            )
            .await?;
    if exists.is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "项目不存在".into()));
    }
    Ok(())
}
pub(crate) fn private_write(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)?;
    Ok(())
}
// 覆盖式写入（0600）：存储切换后重建管理员时刷新 bootstrap/admin.txt。
pub(crate) fn private_replace(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)?;
    Ok(())
}
