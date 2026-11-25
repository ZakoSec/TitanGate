mod history;
mod mitm;
mod proxy;
use anyhow::{Context, Result};
use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocketUpgrade},
        Path, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use clap::Parser;
use futures_util::StreamExt;
use proxy::start_proxy;
use rand::{rngs::OsRng, RngCore};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{sqlite::SqlitePoolOptions, Row, SqlitePool};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
    task::JoinHandle,
};
#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:1488")]
    listen: String,
    #[arg(long, default_value = "titangate-data")]
    data_dir: PathBuf,
    #[arg(long, default_value = "127.0.0.1")]
    public_host: String,
    #[arg(long, default_value = "0.0.0.0")]
    proxy_bind: String,
}
#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct Assets;
struct App {
    db: SqlitePool,
    dir: PathBuf,
    key: [u8; 32],
    host: String,
    bind: String,
    runs: Mutex<HashMap<String, Vec<JoinHandle<()>>>>,
    client: reqwest::Client,
    mitm: mitm::Mitm,
    admin_port: u16,
    // 流量事件广播：(项目 ID, 流量摘要 JSON)，WebSocket 订阅端按项目过滤后推送前端。
    hub: tokio::sync::broadcast::Sender<(String, Value)>,
}
type Shared = Arc<App>;
type ApiResult = std::result::Result<Json<Value>, ApiError>;
struct ApiError(StatusCode, String);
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
impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        anyhow::Error::from(e).into()
    }
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn secret() -> String {
    let mut b = [0; 24];
    OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
fn encrypt(a: &App, p: &str) -> Result<String> {
    let mut n = [0; 24];
    OsRng.fill_bytes(&mut n);
    let c = XChaCha20Poly1305::new((&a.key).into())
        .encrypt(XNonce::from_slice(&n), p.as_bytes())
        .map_err(|_| anyhow::anyhow!("encryption"))?;
    Ok(format!("{}:{}", STANDARD.encode(n), STANDARD.encode(c)))
}
fn decrypt(a: &App, p: &str) -> Result<String> {
    let (n, c) = p.split_once(':').context("ciphertext")?;
    let n = STANDARD.decode(n)?;
    anyhow::ensure!(n.len() == 24, "nonce");
    let bytes = XChaCha20Poly1305::new((&a.key).into())
        .decrypt(XNonce::from_slice(&n), STANDARD.decode(c)?.as_ref())
        .map_err(|_| anyhow::anyhow!("decryption"))?;
    Ok(String::from_utf8(bytes)?)
}
async fn auth(a: &App, h: &HeaderMap) -> Result<String, ApiError> {
    let token = h
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.split(';')
                .find_map(|c| c.trim().strip_prefix("tg_session="))
        })
        .unwrap_or("");
    let row = sqlx::query("SELECT username FROM sessions WHERE token=? AND expires>?")
        .bind(token)
        .bind(now())
        .fetch_optional(&a.db)
        .await?;
    row.map(|r| r.get(0))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "请先登录".into()))
}
async fn owned(a: &App, h: &HeaderMap, id: &str) -> Result<(), ApiError> {
    let owner = auth(a, h).await?;
    let exists: Option<(String,)> =
        sqlx::query_as("SELECT id FROM projects WHERE id=? AND owner=?")
            .bind(id)
            .bind(owner)
            .fetch_optional(&a.db)
            .await?;
    if exists.is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "项目不存在".into()));
    }
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // 依赖树可能同时启用 ring 与 aws-lc-rs feature，显式选定进程级 TLS provider。
    let _ = rustls::crypto::ring::default_provider().install_default();
    for d in ["db", "captures", "keys", "bootstrap"] {
        std::fs::create_dir_all(args.data_dir.join(d))?;
    }
    let kp = args.data_dir.join("keys/master.key");
    let dbpath = args.data_dir.join("db/titangate.sqlite");
    let key: [u8; 32] = if kp.exists() {
        std::fs::read(&kp)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid master key"))?
    } else {
        anyhow::ensure!(!dbpath.exists(), "数据库已存在但主密钥缺失，请恢复密钥");
        let mut k = [0; 32];
        OsRng.fill_bytes(&mut k);
        private_write(&kp, &k)?;
        k
    };
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(dbpath)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .busy_timeout(std::time::Duration::from_secs(5));
    let db = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await?;
    sqlx::raw_sql("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,password TEXT NOT NULL);CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,username TEXT NOT NULL,expires INTEGER NOT NULL);CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,owner TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,http_port INTEGER UNIQUE NOT NULL,socks_port INTEGER UNIQUE NOT NULL,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,desired INTEGER NOT NULL DEFAULT 0);CREATE TABLE IF NOT EXISTS flows(id TEXT PRIMARY KEY,project TEXT NOT NULL,created_at INTEGER NOT NULL,method TEXT NOT NULL,url TEXT NOT NULL,status INTEGER NOT NULL,duration_ms INTEGER NOT NULL,error TEXT NOT NULL,truncated INTEGER NOT NULL);CREATE INDEX IF NOT EXISTS flows_project_time ON flows(project,created_at DESC,id DESC);").execute(&db).await?;
    let columns = sqlx::query("PRAGMA table_info(flows)")
        .fetch_all(&db)
        .await?;
    if !columns
        .iter()
        .any(|r| r.get::<String, _>("name") == "state")
    {
        sqlx::query("ALTER TABLE flows ADD COLUMN state TEXT NOT NULL DEFAULT 'completed'")
            .execute(&db)
            .await?;
    }
    sqlx::query("UPDATE flows SET state='interrupted',error='上次进程退出时连接未结束' WHERE state IN ('connecting','active')").execute(&db).await?;
    let pcols = sqlx::query("PRAGMA table_info(projects)")
        .fetch_all(&db)
        .await?;
    if !pcols.iter().any(|r| r.get::<String, _>("name") == "mitm") {
        sqlx::query("ALTER TABLE projects ADD COLUMN mitm INTEGER NOT NULL DEFAULT 1")
            .execute(&db)
            .await?;
    }
    let fcols = sqlx::query("PRAGMA table_info(flows)")
        .fetch_all(&db)
        .await?;
    if !fcols
        .iter()
        .any(|r| r.get::<String, _>("name") == "wrapped")
    {
        sqlx::query("ALTER TABLE flows ADD COLUMN wrapped INTEGER NOT NULL DEFAULT 0")
            .execute(&db)
            .await?;
    }
    if !pcols
        .iter()
        .any(|r| r.get::<String, _>("name") == "bind_addr")
    {
        sqlx::query("ALTER TABLE projects ADD COLUMN bind_addr TEXT")
            .execute(&db)
            .await?;
    }
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&db)
        .await?;
    if count.0 == 0 {
        let password = secret();
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map_err(|e| anyhow::anyhow!(e.to_string()))?
            .to_string();
        sqlx::query("INSERT INTO users VALUES('admin',?)")
            .bind(hash)
            .execute(&db)
            .await?;
        private_write(
            &args.data_dir.join("bootstrap/admin.txt"),
            format!("username: admin\npassword: {password}\n").as_bytes(),
        )?;
        println!(
            "初始管理员凭据：{}",
            args.data_dir.join("bootstrap/admin.txt").display()
        );
    }
    let root_ca = mitm::load_or_create(&args.data_dir)?;
    let app = Arc::new(App {
        db,
        dir: args.data_dir,
        key,
        host: args.public_host,
        bind: args.proxy_bind,
        runs: Mutex::new(HashMap::new()),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?,
        mitm: root_ca,
        admin_port: args
            .listen
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(0),
        hub: tokio::sync::broadcast::channel(256).0,
    });
    for row in sqlx::query("SELECT id FROM projects WHERE desired=1")
        .fetch_all(&app.db)
        .await?
    {
        let id: String = row.get(0);
        if let Err(e) = start_proxy(app.clone(), &id).await {
            eprintln!("项目 {id} 恢复失败: {e}");
        }
    }
    let router = Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/projects", get(projects).post(create))
        .route("/api/projects/{id}/credentials", post(credentials))
        .route("/api/projects/{id}/start", post(start))
        .route("/api/projects/{id}/stop", post(stop))
        .route("/api/projects/{id}/flows", get(flows))
        .route("/api/projects/{id}/history", get(history::history))
        .route("/api/projects/{id}/settings", post(settings))
        .route("/api/projects/{id}", delete(delete_project))
        .route("/api/projects/{id}/ws", get(ws_events))
        .route("/api/ca", get(ca))
        .route(
            "/api/projects/{id}/flows/{flow}/replay",
            post(history::replay),
        )
        .route("/api/projects/{id}/flows/{flow}", get(flow))
        .route(
            "/health",
            get(|| async { Json(json!({"status":"ok","database":"sqlite"})) }),
        )
        .fallback(asset)
        .layer(axum::middleware::from_fn(csrf))
        .with_state(app);
    let listener = TcpListener::bind(&args.listen).await?;
    println!("TitanGate http://{}", args.listen);
    axum::serve(listener, router).await?;
    Ok(())
}
fn private_write(path: &std::path::Path, data: &[u8]) -> Result<()> {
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
async fn csrf(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if req.method() != axum::http::Method::GET {
        let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
        let host = req.headers().get("host").and_then(|v| v.to_str().ok());
        if let Some(origin) = origin {
            if url::Url::parse(origin)
                .ok()
                .and_then(|u| {
                    u.host_str().map(|h| {
                        format!(
                            "{}{}",
                            h,
                            u.port().map(|p| format!(":{p}")).unwrap_or_default()
                        )
                    })
                })
                .as_deref()
                != host
            {
                return StatusCode::FORBIDDEN.into_response();
            }
        }
    }
    next.run(req).await
}
#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
}
async fn login(State(a): State<Shared>, Json(input): Json<Login>) -> Result<Response, ApiError> {
    let row = sqlx::query("SELECT password FROM users WHERE username=?")
        .bind(&input.username)
        .fetch_optional(&a.db)
        .await?;
    let valid = row
        .and_then(|r| {
            let hash: String = r.get(0);
            PasswordHash::new(&hash).ok().map(|h| {
                Argon2::default()
                    .verify_password(input.password.as_bytes(), &h)
                    .is_ok()
            })
        })
        .unwrap_or(false);
    if !valid {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "用户名或密码错误".into(),
        ));
    }
    let token = secret();
    sqlx::query("INSERT INTO sessions VALUES(?,?,?)")
        .bind(&token)
        .bind(&input.username)
        .bind(now() + 86400)
        .execute(&a.db)
        .await?;
    Ok((
        [(
            "set-cookie",
            format!("tg_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400"),
        )],
        Json(json!({"username":input.username})),
    )
        .into_response())
}
async fn me(State(a): State<Shared>, h: HeaderMap) -> ApiResult {
    Ok(Json(json!({"username":auth(&a,&h).await?})))
}
async fn logout(State(a): State<Shared>, h: HeaderMap) -> Result<Response, ApiError> {
    auth(&a, &h).await?;
    if let Some(c) = h.get("cookie").and_then(|v| v.to_str().ok()) {
        for t in c.split(';') {
            if let Some(t) = t.trim().strip_prefix("tg_session=") {
                sqlx::query("DELETE FROM sessions WHERE token=?")
                    .bind(t)
                    .execute(&a.db)
                    .await?;
            }
        }
    }
    Ok((
        [(
            "set-cookie",
            "tg_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        )],
        Json(json!({"ok":true})),
    )
        .into_response())
}
async fn projects(State(a): State<Shared>, h: HeaderMap) -> ApiResult {
    let owner = auth(&a, &h).await?;
    let rows = sqlx::query("SELECT * FROM projects WHERE owner=? ORDER BY rowid DESC")
        .bind(owner)
        .fetch_all(&a.db)
        .await?;
    let runs = a.runs.lock().await;
    Ok(Json(Value::Array(rows.iter().map(|r|json!({"id":r.get::<String,_>("id"),"name":r.get::<String,_>("name"),"description":r.get::<String,_>("description"),"http_port":r.get::<i64,_>("http_port"),"socks_port":r.get::<i64,_>("http_port"),"username":r.get::<String,_>("username"),"host":a.host,"running":runs.contains_key(&r.get::<String,_>("id")),"mitm":r.get::<i64,_>("mitm")!=0,"bind":effective_bind(&a,&r.try_get::<String,_>("bind_addr").ok())})).collect())))
}
#[derive(Deserialize)]
struct NewProject {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    port: Option<i64>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    bind: Option<String>,
}
// 监听地址：合法 IP；空串或 None 表示跟随全局 --proxy-bind。
fn valid_bind(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}
fn effective_bind(a: &App, stored: &Option<String>) -> String {
    stored
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| a.bind.clone())
}
async fn create(State(a): State<Shared>, h: HeaderMap, Json(p): Json<NewProject>) -> ApiResult {
    let owner = auth(&a, &h).await?;
    if p.name.trim().is_empty() || p.name.len() > 300 || p.description.len() > 4000 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "项目名称或描述长度不正确".into(),
        ));
    }
    let _guard = a.runs.lock().await;
    let used: Vec<(i64, i64)> = sqlx::query_as("SELECT http_port,socks_port FROM projects")
        .fetch_all(&a.db)
        .await?;
    // 端口：自定义优先校验（避开管理端口与已占用端口），否则从默认池自动分配。
    let port = match p.port {
        Some(custom) => {
            if !(1..=65535).contains(&custom) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "端口需在 1-65535 之间".into(),
                ));
            }
            if custom as u16 == a.admin_port {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "该端口已被管理后台占用".into(),
                ));
            }
            if used.iter().any(|r| r.0 == custom || r.1 == custom) {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "该端口已被其他项目占用".into(),
                ));
            }
            custom
        }
        None => (18080..18100)
            .find(|c| !used.iter().any(|r| r.0 == *c))
            .ok_or(ApiError(
                StatusCode::CONFLICT,
                "默认端口池（18080-18099）已分配完毕，请自定义端口".into(),
            ))?,
    };
    let id = uuid::Uuid::new_v4().to_string();
    // 用户名：限字母数字与 . _ -，避免破坏 Basic 认证与 URL 拼接。
    let username = match &p.username {
        Some(u) => {
            let u = u.trim();
            if !valid_username(u) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "用户名需为 1-64 位字母数字或 . _ - 组合".into(),
                ));
            }
            if used_username_exists(&a, u).await? {
                return Err(ApiError(StatusCode::CONFLICT, "该用户名已被占用".into()));
            }
            u.to_string()
        }
        None => format!("tg_{}", &id[..8]),
    };
    // 密码：排除 URL 与认证场景中易出问题的可见字符。
    let plain = match &p.password {
        Some(w) => {
            if !valid_password(w) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "密码需为 1-128 位可见字符，且不含 : @ / \\".to_string(),
                ));
            }
            w.clone()
        }
        None => secret(),
    };
    let password = encrypt(&a, &plain)?;
    let bind = match &p.bind {
        Some(b) => {
            let b = b.trim();
            if !b.is_empty() && !valid_bind(b) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "监听地址需为合法 IP（如 0.0.0.0、127.0.0.1）".into(),
                ));
            }
            if b.is_empty() {
                None
            } else {
                Some(b.to_string())
            }
        }
        None => None,
    };
    sqlx::query("INSERT INTO projects(id,owner,name,description,http_port,socks_port,username,password,bind_addr) VALUES(?,?,?,?,?,?,?,?,?)").bind(&id).bind(owner).bind(&p.name).bind(&p.description).bind(port).bind(port).bind(&username).bind(password).bind(&bind).execute(&a.db).await.map_err(|e| {
        if e.to_string().to_lowercase().contains("unique") {
            ApiError(StatusCode::CONFLICT, "端口或用户名已被占用".into())
        } else {
            ApiError::from(e)
        }
    })?;
    Ok(Json(
        json!({"id":id,"name":p.name,"description":p.description,"http_port":port,"socks_port":port,"username":username,"host":a.host,"running":false,"mitm":true,"bind":effective_bind(&a,&bind)}),
    ))
}
async fn used_username_exists(a: &App, username: &str) -> Result<bool, ApiError> {
    let row: Option<(String,)> = sqlx::query_as("SELECT username FROM projects WHERE username=?")
        .bind(username)
        .fetch_optional(&a.db)
        .await?;
    Ok(row.is_some())
}
async fn credentials(State(a): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> ApiResult {
    owned(&a, &h, &id).await?;
    let r = sqlx::query("SELECT * FROM projects WHERE id=?")
        .bind(id)
        .fetch_one(&a.db)
        .await?;
    let user: String = r.get("username");
    let password = decrypt(&a, &r.get::<String, _>("password"))?;
    let port = r.get::<i64, _>("http_port");
    let mut http =
        url::Url::parse(&format!("http://{}:{}", a.host, port)).map_err(anyhow::Error::from)?;
    http.set_username(&user).ok();
    http.set_password(Some(&password)).ok();
    let mut socks =
        url::Url::parse(&format!("socks5h://{}:{}", a.host, port)).map_err(anyhow::Error::from)?;
    socks.set_username(&user).ok();
    socks.set_password(Some(&password)).ok();
    let http = http.to_string().trim_end_matches('/').to_string();
    let socks = socks.to_string().trim_end_matches('/').to_string();
    Ok(Json(
        json!({"http":http,"socks":socks,"instructions":format!("HTTP/HTTPS 代理: {http}\nSOCKS5 代理: {socks}\n两种协议使用同一端口与凭据。\n用户名: {user}\n密码: {password}\nHTTPS 解密默认开启，客户端需先导入网关根证书（管理台右上角「CA 证书」）。" )}),
    ))
}
#[derive(Deserialize)]
struct Settings {
    #[serde(default)]
    mitm: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    port: Option<i64>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    bind: Option<String>,
}
fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}
fn valid_password(w: &str) -> bool {
    !w.is_empty()
        && w.len() <= 128
        && w.chars()
            .all(|c| c.is_ascii_graphic() && !":@/\\".contains(c))
}
// 项目编辑：名称/描述/端口/用户名/密码/解密开关均可修改；运行中自动重启监听（端口变更后绑定新端口）。
async fn settings(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(s): Json<Settings>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    let row = sqlx::query("SELECT * FROM projects WHERE id=?")
        .bind(&id)
        .fetch_one(&a.db)
        .await?;
    let mut name: String = row.get("name");
    let mut description: String = row.get("description");
    let mut port: i64 = row.get("http_port");
    let mut username: String = row.get("username");
    let mut mitm: bool = row.get::<i64, _>("mitm") != 0;
    let mut bind: Option<String> = row.try_get("bind_addr").ok();
    let mut password_changed = false;
    if let Some(n) = &s.name {
        if n.trim().is_empty() || n.len() > 300 {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "项目名称长度不正确".into(),
            ));
        }
        name = n.clone();
    }
    if let Some(d) = &s.description {
        if d.len() > 4000 {
            return Err(ApiError(StatusCode::BAD_REQUEST, "描述过长".into()));
        }
        description = d.clone();
    }
    if let Some(custom) = s.port {
        if custom != port {
            if !(1..=65535).contains(&custom) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "端口需在 1-65535 之间".into(),
                ));
            }
            if custom as u16 == a.admin_port {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "该端口已被管理后台占用".into(),
                ));
            }
            let used: Vec<(i64, i64)> =
                sqlx::query_as("SELECT http_port,socks_port FROM projects WHERE id<>?")
                    .bind(&id)
                    .fetch_all(&a.db)
                    .await?;
            if used.iter().any(|r| r.0 == custom || r.1 == custom) {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "该端口已被其他项目占用".into(),
                ));
            }
            port = custom;
        }
    }
    if let Some(u) = &s.username {
        let u = u.trim();
        if u != username {
            if !valid_username(u) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "用户名需为 1-64 位字母数字或 . _ - 组合".into(),
                ));
            }
            let taken: Option<(String,)> =
                sqlx::query_as("SELECT username FROM projects WHERE username=? AND id<>?")
                    .bind(u)
                    .bind(&id)
                    .fetch_optional(&a.db)
                    .await?;
            if taken.is_some() {
                return Err(ApiError(StatusCode::CONFLICT, "该用户名已被占用".into()));
            }
            username = u.to_string();
        }
    }
    if let Some(b) = &s.bind {
        let b = b.trim();
        if !b.is_empty() && !valid_bind(b) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "监听地址需为合法 IP（如 0.0.0.0、127.0.0.1）".into(),
            ));
        }
        bind = if b.is_empty() {
            None
        } else {
            Some(b.to_string())
        };
    }
    let mut password_cipher: Option<String> = None;
    if let Some(w) = &s.password {
        if !valid_password(w) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "密码需为 1-128 位可见字符，且不含 : @ / \\".to_string(),
            ));
        }
        password_cipher = Some(encrypt(&a, w)?);
        password_changed = true;
    }
    if let Some(m) = s.mitm {
        mitm = m;
    }
    let running = a.runs.lock().await.contains_key(&id);
    if running {
        let tasks = a.runs.lock().await.remove(&id);
        if let Some(tasks) = tasks {
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                let _ = task.await;
            }
        }
    }
    sqlx::query("UPDATE projects SET name=?,description=?,http_port=?,socks_port=?,username=?,mitm=?,bind_addr=? WHERE id=?")
        .bind(&name)
        .bind(&description)
        .bind(port)
        .bind(port)
        .bind(&username)
        .bind(mitm as i64)
        .bind(&bind)
        .bind(&id)
        .execute(&a.db)
        .await?;
    if password_changed {
        sqlx::query("UPDATE projects SET password=? WHERE id=?")
            .bind(password_cipher.unwrap())
            .bind(&id)
            .execute(&a.db)
            .await?;
    }
    if running {
        start_proxy(a.clone(), &id)
            .await
            .map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    }
    Ok(Json(
        json!({"ok":true,"id":id,"name":name,"description":description,"http_port":port,"socks_port":port,"username":username,"host":a.host,"running":running,"mitm":mitm,"bind":effective_bind(&a,&bind)}),
    ))
}
// 删除项目：停止监听、清理流量记录与抓包文件。
async fn delete_project(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    let tasks = a.runs.lock().await.remove(&id);
    if let Some(tasks) = tasks {
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
    let ids: Vec<(String,)> = sqlx::query_as("SELECT id FROM flows WHERE project=?")
        .bind(&id)
        .fetch_all(&a.db)
        .await?;
    for (fid,) in &ids {
        let _ = std::fs::remove_file(a.dir.join("captures").join(format!("{fid}.json")));
    }
    sqlx::query("DELETE FROM flows WHERE project=?")
        .bind(&id)
        .execute(&a.db)
        .await?;
    sqlx::query("DELETE FROM projects WHERE id=?")
        .bind(&id)
        .execute(&a.db)
        .await?;
    Ok(Json(json!({"ok":true})))
}
async fn ca(State(a): State<Shared>, h: HeaderMap) -> ApiResult {
    auth(&a, &h).await?;
    Ok(Json(
        json!({"pem":a.mitm.pem,"fingerprint":a.mitm.fingerprint}),
    ))
}
// WebSocket 实时推送：认证与项目归属校验通过后升级，按项目过滤广播流量事件。
async fn ws_events(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    owned(&a, &h, &id).await?;
    let rx = a.hub.subscribe();
    Ok(ws.on_upgrade(move |mut socket| async move {
        let _ = socket
            .send(Message::Text(
                json!({"type":"hello","project":id}).to_string().into(),
            ))
            .await;
        eprintln!("流量页 WebSocket 已连接（项目 {id}）");
        let mut rx = rx;
        loop {
            tokio::select! {
                event = rx.recv() => match event {
                    Ok((project, flow)) if project == id => {
                        if socket.send(Message::Text(flow.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                },
                incoming = socket.recv() => match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => break,
                },
            }
        }
        eprintln!("流量页 WebSocket 已断开（项目 {id}）");
    }))
}
async fn start(State(a): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> ApiResult {
    owned(&a, &h, &id).await?;
    start_proxy(a, &id)
        .await
        .map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(json!({"ok":true})))
}
async fn stop(State(a): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> ApiResult {
    owned(&a, &h, &id).await?;
    if let Some(tasks) = a.runs.lock().await.remove(&id) {
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
    sqlx::query("UPDATE projects SET desired=0 WHERE id=?")
        .bind(id)
        .execute(&a.db)
        .await?;
    Ok(Json(json!({"ok":true})))
}
async fn flows(State(a): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> ApiResult {
    owned(&a, &h, &id).await?;
    let rows = sqlx::query(
        "SELECT * FROM flows WHERE project=? AND wrapped=0 ORDER BY created_at DESC,id DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(&a.db)
    .await?;
    Ok(Json(Value::Array(rows.iter().map(flow_json).collect())))
}
fn flow_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({"state":r.get::<String,_>("state"),"id":r.get::<String,_>("id"),"created_at":r.get::<i64,_>("created_at"),"method":r.get::<String,_>("method"),"url":r.get::<String,_>("url"),"status":r.get::<i64,_>("status"),"duration_ms":r.get::<i64,_>("duration_ms"),"error":r.get::<String,_>("error"),"truncated":r.get::<i64,_>("truncated")!=0})
}
async fn flow(
    State(a): State<Shared>,
    h: HeaderMap,
    Path((id, f)): Path<(String, String)>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    let r = sqlx::query("SELECT * FROM flows WHERE project=? AND id=?")
        .bind(&id)
        .bind(&f)
        .fetch_optional(&a.db)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "流量不存在".into()))?;
    let mut v = flow_json(&r);
    let bytes = tokio::fs::read(a.dir.join("captures").join(format!("{f}.json")))
        .await
        .map_err(anyhow::Error::from)?;
    let body: Value = serde_json::from_slice(&bytes).map_err(anyhow::Error::from)?;
    v["request"] = body["request"].clone();
    v["response"] = body["response"].clone();
    Ok(Json(v))
}
async fn asset(uri: axum::http::Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = if path.is_empty() { "index.html" } else { path };
    if let Some(file) = Assets::get(path) {
        return (
            [(
                "content-type",
                mime_guess::from_path(path)
                    .first_or_octet_stream()
                    .to_string(),
            )],
            file.data.into_owned(),
        )
            .into_response();
    }
    if let Some(file) = Assets::get("index.html") {
        return ([("content-type", "text/html")], file.data.into_owned()).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}
