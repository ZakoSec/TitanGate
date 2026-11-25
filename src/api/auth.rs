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
pub(super) async fn health(State(a): State<Shared>) -> ApiResult {
    let backend = a.db.read().await.backend();
    let raw = a.db_target.lock().unwrap().clone();
    Ok(Json(json!({
        "status":"ok",
        "database":backend.name(),
        "target":display_target(&raw, &a.dir),
        "locked":a.database_locked,
    })))
}
pub(super) async fn login(
    State(a): State<Shared>,
    Json(input): Json<Login>,
) -> Result<Response, ApiError> {
    let row: Option<(String,)> =
        a.db.read()
            .await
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
    Ok(Json(json!({"username":auth(&a,&h).await?})))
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
