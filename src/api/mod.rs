// API 路由装配与 CSRF 中间件。
pub(crate) mod auth;
pub(crate) mod flows;
pub(crate) mod projects;
pub(crate) mod system;
use crate::*;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Router,
};

pub(crate) fn routes(app: Shared) -> Router {
    Router::new()
        .route("/api/login", post(auth::login))
        .route("/api/logout", post(auth::logout))
        .route("/api/me", get(auth::me))
        .route("/health", get(auth::health))
        .route(
            "/api/projects",
            get(projects::projects).post(projects::create),
        )
        .route(
            "/api/projects/{id}/credentials",
            post(projects::credentials),
        )
        .route("/api/projects/{id}/start", post(projects::start))
        .route("/api/projects/{id}/stop", post(projects::stop))
        .route("/api/projects/{id}/settings", post(projects::settings))
        .route("/api/projects/{id}", delete(projects::delete_project))
        .route("/api/projects/{id}/flows", get(flows::flows))
        .route("/api/projects/{id}/history", get(history::history))
        .route("/api/ca", get(flows::ca))
        .route("/api/system/database", post(system::switch_database))
        .route("/api/projects/{id}/ws", get(flows::ws_events))
        .route(
            "/api/projects/{id}/flows/{flow}/replay",
            post(history::replay),
        )
        .route("/api/projects/{id}/flows/{flow}", get(flows::flow))
        .fallback(asset)
        .layer(axum::middleware::from_fn(csrf))
        .with_state(app)
}
pub(crate) async fn csrf(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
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
