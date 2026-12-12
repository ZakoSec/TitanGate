// 存储切换：管理后台在线切换 SQLite / PostgreSQL。
// 流程：停止全部代理 → 连接目标库并迁移 → 归属校验（项目密文 + 管理员哈希）→
// 空库重建管理员 → .env 先落盘 → 换库（写锁）→ 恢复期望运行的项目。
// 登录会话为 JWT（由本机 master.key 派生密钥签发、不落库），切换后保持有效。
use crate::*;
use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::State;
use proxy::start_proxy;
use serde::Deserialize;

#[derive(Deserialize)]
pub(super) struct SwitchDb {
    kind: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    url: String,
}
pub(super) async fn switch_database(
    State(a): State<Shared>,
    h: HeaderMap,
    Json(input): Json<SwitchDb>,
) -> ApiResult {
    let _lifecycle = a.lifecycle.lock().await;
    cookie_username(&a, &h)?;
    let selection = match input.kind.as_str() {
        "postgres" => {
            let url = input.url.trim();
            if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "PostgreSQL 连接串需以 postgres:// 或 postgresql:// 开头".into(),
                ));
            }
            url.to_string()
        }
        "sqlite" => {
            let raw = input.path.trim();
            if raw.starts_with("sqlite:") {
                // sqlite: 连接串等价于任意路径（含内存库），仅保留给启动参数使用。
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "切换接口请填写普通文件路径（数据目录内）".into(),
                ));
            }
            if !raw.is_empty() {
                // 越界路径在此给出明确错误；通过后规范化为相对数据目录的路径持久化。
                store::resolve_sqlite_path(raw, &a.dir)
                    .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
            }
            store::canonical_target(raw, &a.dir)
        }
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "kind 需为 sqlite 或 postgres".into(),
            ))
        }
    };
    // 停止全部代理监听与活动连接：切换期间流量会中断，前端提交前已明确提示。
    let stopped = stop_all(&a).await;
    if let Err(e) = proxy::capture::flush(&a).await {
        restart_stopped(&a, &stopped).await;
        return Err(e.into());
    }
    // 连接、迁移与校验全部在写锁外完成；此后任何失败都必须恢复代理并保留原库。
    let prepared = prepare(&a, &selection).await;
    let (new_db, boot, bootstrap_kind) = match prepared {
        Ok(v) => v,
        Err(e) => {
            restart_stopped(&a, &stopped).await;
            return Err(e);
        }
    };
    // .env 先落盘再换库：两者任一失败都不会出现「运行库与 .env 不一致」；
    // 进程若在两步之间崩溃，重启后加载的正是已写入 .env 的目标库。
    if !a.database_locked {
        if let Err(e) = envfile::set(&a.dir, "DATABASE_URL", &selection) {
            new_db.close().await;
            restart_stopped(&a, &stopped).await;
            return Err(anyhow::anyhow!("写入 .env 失败: {e}").into());
        }
    }
    // 换库：写锁瞬时持有；旧库在锁外优雅关闭。
    let old = std::mem::replace(&mut *a.db.write().await, new_db);
    *a.db_target.lock().unwrap() = selection.clone();
    let _ = old.close().await;
    // 新库中期望运行的项目自动恢复（与应用重启行为一致）。
    for (id,) in
        a.db.read()
            .await
            .fetch_all::<(String,)>("SELECT id FROM projects WHERE desired=1", &[])
            .await?
    {
        if let Err(e) = start_proxy(a.clone(), &id).await {
            eprintln!("项目 {id} 切换后恢复失败: {e}");
        }
    }
    let backend = a.db.read().await.backend();
    Ok(Json(json!({
        "ok":true,
        "database":backend.name(),
        "target":display_target(&selection, &a.dir),
        "bootstrapped":boot.is_some(),
        "bootstrap_kind":bootstrap_kind,
        "admin_username":boot.as_ref().map(|b| b.0.clone()),
        "admin_password":boot.map(|b| b.1),
        "locked":a.database_locked,
    })))
}
// 目标库准备：连接、迁移、归属校验、空库重建管理员。
// 任何一步失败都关闭目标库连接并返回错误（调用方负责恢复代理）。
async fn prepare(
    a: &App,
    selection: &str,
) -> Result<(Db, Option<(String, String)>, &'static str), ApiError> {
    let (new_db, backend) = store::connect(selection, &a.dir)
        .await
        .map_err(|e| ApiError(StatusCode::CONFLICT, format!("无法连接目标数据库: {e:#}")))?;
    if let Err(e) = store::migrate(&new_db, backend).await {
        let _ = new_db.close().await;
        return Err(anyhow::anyhow!("目标库迁移失败: {e}").into());
    }
    // 归属校验 1：项目密文必须能用本实例主密钥解密，否则是其他实例写入的库。
    let existing: Option<(String,)> = new_db
        .fetch_optional("SELECT password FROM projects", &[])
        .await?;
    if let Some((cipher,)) = &existing {
        if decrypt(a, cipher).is_err() {
            let _ = new_db.close().await;
            return Err(ApiError(
                StatusCode::CONFLICT,
                "目标数据库已由其他实例写入（主密钥不匹配），已取消切换".into(),
            ));
        }
    }
    // 空库重建管理员；非空库做归属校验 2：
    // 目标库含管理员但没有任何项目时，校验其哈希与本实例 .env 密码一致，
    // 不一致视为其他实例初始化的库（否则切换后一旦会话过期就会被锁在外面）。
    let count: (i64,) = new_db.fetch_one("SELECT COUNT(*) FROM users", &[]).await?;
    let env = envfile::load(&a.dir);
    let env_username = env.get("ADMIN_USERNAME").cloned().unwrap_or("admin".into());
    let env_password = envfile::admin_password(&a.dir);
    if count.0 > 0 {
        if existing.is_none() {
            let row: Option<(String, String)> = new_db
                .fetch_optional(
                    "SELECT username,password FROM users WHERE username=?",
                    &[Val::s(&env_username)],
                )
                .await?;
            let matches = match (row, env_password) {
                (Some((_, hash)), Some(pw)) => PasswordHash::new(&hash)
                    .map(|parsed| {
                        Argon2::default()
                            .verify_password(pw.as_bytes(), &parsed)
                            .is_ok()
                    })
                    .unwrap_or(false),
                _ => false,
            };
            if !matches {
                let _ = new_db.close().await;
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "目标库已由其他实例初始化（管理员凭据与本实例 .env 不一致），已取消切换；\
                     如确属本实例数据请核对 .env 的 ADMIN_PASSWORD 后重试"
                        .into(),
                ));
            }
        }
        return Ok((new_db, None, "none"));
    }
    // 空库：凭据只存 .env，已配置则沿用；缺失则生成并写回（同时回显给用户）。
    let (username, password, generated) =
        envfile::ensure_admin(&a.dir).map_err(|e| anyhow::anyhow!("写入 .env 失败: {e}"))?;
    let bootstrap_kind = if generated { "generated" } else { "env" };
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map_err(|e| anyhow::anyhow!(e.to_string()))?
        .to_string();
    new_db
        .execute(
            "INSERT INTO users VALUES(?,?)",
            &[Val::s(&username), Val::s(hash)],
        )
        .await?;
    let boot = if generated {
        Some((username, password))
    } else {
        None
    };
    Ok((new_db, boot, bootstrap_kind))
}
// 停止全部项目的监听与任务，返回被停止的项目 ID（用于失败回滚时恢复）。
pub(crate) async fn stop_all(a: &Shared) -> Vec<String> {
    let mut runs = a.runs.lock().await;
    let ids: Vec<String> = runs.keys().cloned().collect();
    for (_, tasks) in runs.iter_mut() {
        for task in tasks.iter() {
            task.abort();
        }
    }
    for (_, tasks) in runs.iter_mut() {
        for task in tasks.drain(..) {
            let _ = task.await;
        }
    }
    runs.clear();
    ids
}
async fn restart_stopped(a: &Shared, ids: &[String]) {
    for id in ids {
        if let Err(e) = start_proxy(a.clone(), id).await {
            eprintln!("项目 {id} 恢复失败: {e}");
        }
    }
}
