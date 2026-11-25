// 代理项目 API：创建/列表/编辑/删除/启停与凭据下发。
use crate::proxy::start_proxy;
use crate::*;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use store::{ProjectRow, Val};

pub(super) async fn projects(State(a): State<Shared>, h: HeaderMap) -> ApiResult {
    let owner = auth(&a, &h).await?;
    let seq = a.db.read().await.backend().seq_col();
    let rows: Vec<ProjectRow> =
        a.db.read()
            .await
            .fetch_all(
                &format!("SELECT * FROM projects WHERE owner=? ORDER BY {seq} DESC"),
                &[Val::s(&owner)],
            )
            .await?;
    let runs = a.runs.lock().await;
    Ok(Json(Value::Array(rows.iter().map(|r|json!({"id":r.id,"name":r.name,"description":r.description,"http_port":r.http_port,"socks_port":r.socks_port,"username":r.username,"host":a.host,"running":runs.contains_key(&r.id),"mitm":r.mitm!=0,"bind":effective_bind(&a,&r.bind_addr)})).collect())))
}
#[derive(Deserialize)]
pub(super) struct NewProject {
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
pub(super) fn valid_bind(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}
pub(super) fn effective_bind(a: &App, stored: &Option<String>) -> String {
    stored
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| a.bind.clone())
}
pub(super) async fn create(
    State(a): State<Shared>,
    h: HeaderMap,
    Json(p): Json<NewProject>,
) -> ApiResult {
    let owner = auth(&a, &h).await?;
    if p.name.trim().is_empty() || p.name.len() > 300 || p.description.len() > 4000 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "项目名称或描述长度不正确".into(),
        ));
    }
    let _guard = a.runs.lock().await;
    let used: Vec<(i64, i64)> =
        a.db.read()
            .await
            .fetch_all("SELECT http_port,socks_port FROM projects", &[])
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
    a.db.read().await.execute(
        "INSERT INTO projects(id,owner,name,description,http_port,socks_port,username,password,bind_addr) VALUES(?,?,?,?,?,?,?,?,?)",
        &[Val::s(&id), Val::s(owner), Val::s(&p.name), Val::s(&p.description), Val::i(port), Val::i(port), Val::s(&username), Val::s(password), Val::OptS(bind.clone())],
    ).await.map_err(|e| {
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
pub(super) async fn used_username_exists(a: &App, username: &str) -> Result<bool, ApiError> {
    let row: Option<(String,)> =
        a.db.read()
            .await
            .fetch_optional(
                "SELECT username FROM projects WHERE username=?",
                &[Val::s(username)],
            )
            .await?;
    Ok(row.is_some())
}
pub(super) async fn credentials(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    let r: ProjectRow =
        a.db.read()
            .await
            .fetch_one("SELECT * FROM projects WHERE id=?", &[Val::s(&id)])
            .await?;
    let user = r.username;
    let password = decrypt(&a, &r.password)?;
    let port = r.http_port;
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
pub(super) struct Settings {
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
pub(super) fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}
pub(super) fn valid_password(w: &str) -> bool {
    !w.is_empty()
        && w.len() <= 128
        && w.chars()
            .all(|c| c.is_ascii_graphic() && !":@/\\".contains(c))
}
// 项目编辑：名称/描述/端口/用户名/密码/解密开关均可修改；运行中自动重启监听（端口变更后绑定新端口）。
pub(super) async fn settings(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(s): Json<Settings>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    let row: ProjectRow =
        a.db.read()
            .await
            .fetch_one("SELECT * FROM projects WHERE id=?", &[Val::s(&id)])
            .await?;
    let mut name: String = row.name;
    let mut description: String = row.description;
    let mut port: i64 = row.http_port;
    let mut username: String = row.username;
    let mut mitm: bool = row.mitm != 0;
    let mut bind: Option<String> = row.bind_addr;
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
                a.db.read()
                    .await
                    .fetch_all(
                        "SELECT http_port,socks_port FROM projects WHERE id<>?",
                        &[Val::s(&id)],
                    )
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
                a.db.read()
                    .await
                    .fetch_optional(
                        "SELECT username FROM projects WHERE username=? AND id<>?",
                        &[Val::s(u), Val::s(&id)],
                    )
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
    a.db.read().await.execute(
        "UPDATE projects SET name=?,description=?,http_port=?,socks_port=?,username=?,mitm=?,bind_addr=? WHERE id=?",
        &[Val::s(&name), Val::s(&description), Val::i(port), Val::i(port), Val::s(&username), Val::i(mitm as i64), Val::OptS(bind.clone()), Val::s(&id)],
    ).await?;
    if password_changed {
        a.db.read()
            .await
            .execute(
                "UPDATE projects SET password=? WHERE id=?",
                &[Val::s(password_cipher.unwrap()), Val::s(&id)],
            )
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
pub(super) async fn delete_project(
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
    let ids: Vec<(String,)> =
        a.db.read()
            .await
            .fetch_all("SELECT id FROM flows WHERE project=?", &[Val::s(&id)])
            .await?;
    for (fid,) in &ids {
        let _ = std::fs::remove_file(a.dir.join("captures").join(format!("{fid}.json")));
    }
    a.db.read()
        .await
        .execute("DELETE FROM flows WHERE project=?", &[Val::s(&id)])
        .await?;
    a.db.read()
        .await
        .execute("DELETE FROM projects WHERE id=?", &[Val::s(&id)])
        .await?;
    Ok(Json(json!({"ok":true})))
}
pub(super) async fn start(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    start_proxy(a, &id)
        .await
        .map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(json!({"ok":true})))
}
pub(super) async fn stop(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    if let Some(tasks) = a.runs.lock().await.remove(&id) {
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
    a.db.read()
        .await
        .execute("UPDATE projects SET desired=0 WHERE id=?", &[Val::s(id)])
        .await?;
    Ok(Json(json!({"ok":true})))
}
