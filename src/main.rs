mod api;
mod envfile;
mod history;
mod migrate_captures;
mod mitm;
mod state;
pub(crate) use state::*;
mod proxy;
mod rawhead;
mod store;
use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use clap::Parser;
use proxy::start_proxy;
use rust_embed::RustEmbed;
#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:1488")]
    listen: String,
    #[arg(long, default_value = "titangate-data")]
    data_dir: PathBuf,
    /// 数据库：postgres://… 或 SQLite 文件路径。
    /// 优先级：本参数 > 数据目录 .env 的 DATABASE_URL > 数据目录默认 SQLite。
    /// 连接失败时直接报错退出，不自动切换数据库。
    #[arg(long, default_value = "")]
    database: String,
    #[arg(long, default_value = "127.0.0.1")]
    public_host: String,
    #[arg(long, default_value = "0.0.0.0")]
    proxy_bind: String,
    /// 用 .env 中的管理员凭据重置登录密码（忘记密码或升级后凭据不一致时使用）。
    #[arg(long)]
    reset_admin: bool,
}
#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct Assets;
#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // 依赖树可能同时启用 ring 与 aws-lc-rs feature，显式选定进程级 TLS provider。
    let _ = rustls::crypto::ring::default_provider().install_default();
    for d in ["captures", "keys"] {
        std::fs::create_dir_all(args.data_dir.join(d))?;
    }
    // .env（数据目录内）：默认管理员账号与数据库选择；启动即收紧权限。
    envfile::migrate_legacy(&args.data_dir);
    let env = envfile::load(&args.data_dir);
    envfile::secure(&args.data_dir);
    let locked = !args.database.trim().is_empty();
    // 规范化选择：数据目录内路径存为相对数据目录的形式，避免 .env 依赖当前工作目录。
    let raw_selection = if locked {
        args.database.trim().to_string()
    } else {
        env.get("DATABASE_URL").cloned().unwrap_or_default()
    };
    let mut selection = store::canonical_target(&raw_selection, &args.data_dir);
    if !locked {
        // .env 属于配置文件：SQLite 路径失效（如数据目录被复制/搬迁后越界）时告警并回退默认库，
        // 避免整个实例无法启动；CLI --database 是显式选择，越界仍硬失败。
        let is_sqlite_path = !selection.is_empty()
            && !selection.starts_with("postgres://")
            && !selection.starts_with("postgresql://")
            && !selection.starts_with("sqlite:");
        if is_sqlite_path && store::resolve_sqlite_path(&selection, &args.data_dir).is_err() {
            // 先按文件名在数据目录 db/ 内找同名库（数据目录被复制/搬迁的典型场景），
            // 找不到才回退默认库。
            let remapped = std::path::Path::new(&selection)
                .file_name()
                .map(|name| args.data_dir.join("db").join(name))
                .filter(|candidate| candidate.is_file());
            match remapped {
                Some(_) => {
                    let name = std::path::Path::new(&selection)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    eprintln!(
                        "警告：.env 的 DATABASE_URL 越界（{selection}），已改指向数据目录内同名库 db/{name}"
                    );
                    selection = format!("db/{name}");
                }
                None => {
                    eprintln!(
                        "警告：.env 的 DATABASE_URL 不可用（{selection}），已回退到数据目录默认 SQLite"
                    );
                    selection = String::new();
                }
            }
        }
        if selection != raw_selection {
            if let Err(e) = envfile::set(&args.data_dir, "DATABASE_URL", &selection) {
                eprintln!("规范化 .env DATABASE_URL 失败: {e}");
            }
        }
    }
    let (db, backend) = store::connect(&selection, &args.data_dir).await?;
    store::migrate(&db, backend).await?;
    // 主密钥保护加密的项目凭据：库里已有加密数据而密钥缺失时拒绝启动。
    let kp = args.data_dir.join("keys/master.key");
    let key: [u8; 32] = if kp.exists() {
        std::fs::read(&kp)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid master key"))?
    } else {
        let encrypted: (i64,) = db.fetch_one("SELECT COUNT(*) FROM projects", &[]).await?;
        anyhow::ensure!(
            encrypted.0 == 0,
            "数据库已有加密数据但主密钥缺失，请恢复 keys/master.key 后重启"
        );
        let mut k = [0; 32];
        OsRng.fill_bytes(&mut k);
        private_write(&kp, &k)?;
        k
    };
    db.execute(
        "UPDATE flows SET state='interrupted',error='上次进程退出时连接未结束' WHERE state IN ('connecting','active')",
        &[],
    )
    .await?;
    let count: (i64,) = db.fetch_one("SELECT COUNT(*) FROM users", &[]).await?;
    if count.0 == 0 || args.reset_admin {
        // 首次引导（或 --reset-admin 重置）：管理员账号密码取 .env
        //（ADMIN_USERNAME / ADMIN_PASSWORD），缺省随机生成并写回 .env——凭据只存 .env 一处。
        let (username, password, generated) = envfile::ensure_admin(&args.data_dir)?;
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map_err(|e| anyhow::anyhow!(e.to_string()))?
            .to_string();
        db.execute(
            "INSERT INTO users VALUES(?,?) ON CONFLICT(username) DO UPDATE SET password=excluded.password",
            &[Val::s(&username), Val::s(hash)],
        )
        .await?;
        if args.reset_admin {
            println!(
                "已重置管理员密码：{username}（凭据见 {}）",
                args.data_dir.join(".env").display()
            );
        } else if generated {
            println!(
                "初始管理员凭据已生成：{}（username: {username}）",
                args.data_dir.join(".env").display()
            );
        } else {
            println!(
                "已按 .env 配置创建管理员：{username}（{}）",
                args.data_dir.join(".env").display()
            );
        }
    } else {
        // 一致性校验：.env 中的密码必须能验证当前管理员哈希，否则提示恢复方式。
        let row: Option<(String, String)> = db
            .fetch_optional("SELECT username,password FROM users", &[])
            .await?;
        if let (Some((username, hash)), Some(pw)) = (row, envfile::admin_password(&args.data_dir)) {
            let ok = PasswordHash::new(&hash)
                .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
                .unwrap_or(false);
            if !ok {
                eprintln!(
                    "警告：.env 的 ADMIN_PASSWORD 与数据库管理员 {username} 不一致，\
                     登录将失败。可执行 `--reset-admin` 用 .env 凭据重置。"
                );
            }
        }
    }
    // JWT epoch：--reset-admin 时轮换（旧令牌全部失效），平时加载或首次创建。
    let jwt_epoch = if args.reset_admin {
        state::rotate_epoch(&args.data_dir)?
    } else {
        state::load_or_create_epoch(&args.data_dir)?
    };
    let root_ca = mitm::load_or_create(&args.data_dir)?;
    let app = Arc::new(App {
        db: RwLock::new(db),
        lifecycle: Mutex::new(()),
        capture: Mutex::new(Default::default()),
        capture_flush: Mutex::new(()),
        db_target: std::sync::Mutex::new(selection),
        database_locked: locked,
        dir: args.data_dir,
        key,
        jwt_key: state::derive_jwt_key(&key, &jwt_epoch),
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
    migrate_captures::run(&app).await;
    // 流量批量落库 flusher：与实例同生命周期（Weak 持有，切换数据库后仍指向本实例）。
    {
        let weak = std::sync::Arc::downgrade(&app);
        tokio::spawn(proxy::capture::flusher(weak));
    }
    for (id,) in app
        .db
        .read()
        .await
        .fetch_all::<(String,)>("SELECT id FROM projects WHERE desired=1", &[])
        .await?
    {
        if let Err(e) = start_proxy(app.clone(), &id).await {
            eprintln!("项目 {id} 恢复失败: {e}");
        }
    }
    let router = api::routes(app.clone());
    let listener = TcpListener::bind(&args.listen).await?;
    println!("TitanGate http://{}", args.listen);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, router).with_graceful_shutdown(async {
        let _ = shutdown_rx.await;
    });
    let server = std::future::IntoFuture::into_future(server);
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result?,
        _ = shutdown_signal() => {
            let _ = shutdown_tx.send(());
            let _lifecycle = app.lifecycle.lock().await;
            api::system::stop_all(&app).await;
            proxy::capture::flush(&app).await?;
            let db = app.db.read().await;
            db.execute("UPDATE flows SET state='interrupted',error='服务停止时连接未结束' WHERE state IN ('connecting','active')", &[]).await?;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut server).await;
        }
    }
    Ok(())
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

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
