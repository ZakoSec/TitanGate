// 存储切换：管理后台在线切换 SQLite / PostgreSQL。
// 流程：停止全部代理 → 连接目标库并迁移 → 主密钥一致性校验 → 空库重建管理员 →
// 换库（写锁）→ 选择写入 .env → 恢复期望运行的项目。切换后旧会话失效，需重新登录。
use crate::*;
use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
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
    auth(&a, &h).await?;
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
            if !raw.is_empty() {
                // 提前拦截越界路径（connect 内部还有同样校验，此处给出更明确的位置提示）
                let resolved = if std::path::Path::new(raw).is_absolute() {
                    std::path::PathBuf::from(raw)
                } else {
                    a.dir.join(raw)
                };
                if !store::normalize_path(&resolved).starts_with(&store::normalize_path(&a.dir)) {
                    return Err(ApiError(
                        StatusCode::BAD_REQUEST,
                        "SQLite 路径必须在数据目录内，不允许 ../ 或绝对路径越界".into(),
                    ));
                }
            }
            raw.to_string()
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
    // 先在写锁外完成连接、迁移与校验，失败则保留原库、无需回滚。
    let connect = store::connect(&selection, &a.dir).await;
    let new_db = match connect {
        Ok((db, backend)) => {
            if let Err(e) = store::migrate(&db, backend).await {
                let _ = db.close().await;
                restart_stopped(&a, &stopped).await;
                return Err(anyhow::anyhow!("目标库迁移失败: {e}").into());
            }
            db
        }
        Err(e) => {
            restart_stopped(&a, &stopped).await;
            return Err(ApiError(
                StatusCode::CONFLICT,
                format!("无法连接目标数据库: {e:#}"),
            ));
        }
    };
    // 主密钥一致性：目标库已有项目但无法用本实例密钥解密 → 属于其他实例，拒绝切换。
    let existing: Option<(String,)> = new_db
        .fetch_optional("SELECT password FROM projects", &[])
        .await?;
    if let Some((cipher,)) = &existing {
        if decrypt(&a, cipher).is_err() {
            let _ = new_db.close().await;
            restart_stopped(&a, &stopped).await;
            return Err(ApiError(
                StatusCode::CONFLICT,
                "目标数据库已由其他实例写入（主密钥不匹配），已取消切换".into(),
            ));
        }
    }
    // 空库重建管理员：账号密码取 .env（ADMIN_USERNAME / ADMIN_PASSWORD）。
    // bootstrap 状态：generated=.env 未配置密码随机生成（需回显保存）；
    // env=沿用 .env 配置（无需回显）；none=目标库已有账号。
    let mut boot = None;
    let mut bootstrap_kind = "none";
    let count: (i64,) = new_db.fetch_one("SELECT COUNT(*) FROM users", &[]).await?;
    if count.0 == 0 {
        let env = envfile::load(&a.dir);
        let username = env.get("ADMIN_USERNAME").cloned().unwrap_or("admin".into());
        let from_env = env.get("ADMIN_PASSWORD");
        let password = from_env.cloned().unwrap_or_else(secret);
        bootstrap_kind = if from_env.is_none() {
            "generated"
        } else {
            "env"
        };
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
        private_replace(
            &a.dir.join("bootstrap/admin.txt"),
            format!("username: {username}\npassword: {password}\n").as_bytes(),
        )?;
        if from_env.is_none() {
            boot = Some((username, password));
        }
    }
    // 换库：写锁瞬时持有；旧库在锁外优雅关闭。
    let old = std::mem::replace(&mut *a.db.write().await, new_db);
    *a.db_target.lock().unwrap() = selection.clone();
    if !a.database_locked {
        envfile::set(&a.dir, "DATABASE_URL", &selection)
            .map_err(|e| anyhow::anyhow!("写入 .env 失败: {e}"))?;
    }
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
// 停止全部项目的监听与任务，返回被停止的项目 ID（用于失败回滚时恢复）。
async fn stop_all(a: &Shared) -> Vec<String> {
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
