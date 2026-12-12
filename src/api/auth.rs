// 认证与会话 API：登录、注销、当前用户与健康检查。
use crate::*;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use store::Val;

#[derive(Deserialize)]
pub(super) struct Login {
    username: String,
    password: String,
}
pub(super) async fn health(State(a): State<Shared>, h: HeaderMap) -> ApiResult {
    let backend = a.db.read().await.backend();
    // 数据库目标地址与锁定状态仅对已登录会话返回；
    // 未认证访问只暴露监控所需的最小信息。
    match cookie_username(&a, &h) {
        Ok(_) => {
            let raw = a.db_target.lock().unwrap().clone();
            Ok(Json(json!({
                "status":"ok",
                "database":backend.name(),
                "target":display_target(&raw, &a.dir),
                "locked":a.database_locked,
                "capture":proxy::capture::metrics(&a).await,
            })))
        }
        Err(_) => Ok(Json(json!({"status":"ok","database":backend.name()}))),
    }
}
pub(super) async fn login(
    State(a): State<Shared>,
    Json(input): Json<Login>,
) -> Result<Response, ApiError> {
    let db = a.db.read().await;
    let row: Option<(String,)> = db
        .fetch_optional(
            "SELECT password FROM users WHERE username=?",
            &[Val::s(&input.username)],
        )
        .await?;
    let valid = row
        .and_then(|(hash,)| {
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
    let token = sign_session(&a, &input.username)?;
    Ok((
        [(
            "set-cookie",
            format!("tg_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400"),
        )],
        Json(json!({"username":input.username})),
    )
        .into_response())
}
pub(super) async fn me(State(a): State<Shared>, h: HeaderMap) -> ApiResult {
    Ok(Json(json!({"username":cookie_username(&a,&h)?})))
}
// JWT 无服务端状态：登出即客户端弃置 Cookie（令牌本身到 TTL 自然失效）。
pub(super) async fn logout() -> Response {
    (
        [(
            "set-cookie",
            "tg_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        )],
        Json(json!({"ok":true})),
    )
        .into_response()
}
