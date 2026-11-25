mod api;
mod envfile;
mod history;
mod mitm;
mod state;
pub(crate) use state::*;
mod proxy;
mod rawhead;
mod store;
use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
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
}
#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct Assets;
#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // 依赖树可能同时启用 ring 与 aws-lc-rs feature，显式选定进程级 TLS provider。
    let _ = rustls::crypto::ring::default_provider().install_default();
    for d in ["captures", "keys", "bootstrap"] {
        std::fs::create_dir_all(args.data_dir.join(d))?;
    }
    // .env（数据目录内）：默认管理员账号与数据库选择。
    let env = envfile::load(&args.data_dir);
    let locked = !args.database.trim().is_empty();
    let selection = if locked {
        args.database.trim().to_string()
    } else {
        env.get("DATABASE_URL").cloned().unwrap_or_default()
    };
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
    if count.0 == 0 {
        // 首次引导：管理员账号优先取 .env（ADMIN_USERNAME/ADMIN_PASSWORD），缺省随机。
        let username = env.get("ADMIN_USERNAME").cloned().unwrap_or("admin".into());
        let password = env.get("ADMIN_PASSWORD").cloned().unwrap_or_else(secret);
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map_err(|e| anyhow::anyhow!(e.to_string()))?
            .to_string();
        db.execute(
            "INSERT INTO users VALUES(?,?)",
            &[Val::s(&username), Val::s(hash)],
        )
        .await?;
        private_write(
            &args.data_dir.join("bootstrap/admin.txt"),
            format!("username: {username}\npassword: {password}\n").as_bytes(),
        )?;
        println!(
            "初始管理员凭据：{}",
            args.data_dir.join("bootstrap/admin.txt").display()
        );
    }
    let root_ca = mitm::load_or_create(&args.data_dir)?;
    let app = Arc::new(App {
        db: RwLock::new(db),
        db_target: std::sync::Mutex::new(selection),
        database_locked: locked,
        dir: args.data_dir,
        key,
        jwt_key: state::derive_jwt_key(&key),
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
    let router = api::routes(app);
    let listener = TcpListener::bind(&args.listen).await?;
    println!("TitanGate http://{}", args.listen);
    axum::serve(listener, router).await?;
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
