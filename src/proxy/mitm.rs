// HTTPS MITM：CONNECT 解密、站点证书 TLS 接入与内层请求处理。
use super::capture::save_record;
use super::http::forward_http;
use super::{head_text, Proxy};
use crate::*;
use axum::extract::State;

pub(super) async fn mitm_connect(
    p: Proxy,
    record_id: String,
    target: String,
    mut req: axum::extract::Request,
    began: Instant,
) -> Response {
    let upgrade = hyper::upgrade::on(&mut req);
    let app = p.app.clone();
    let runs_app = app.clone();
    let project = p.project.clone();
    let task = tokio::spawn(async move {
        let io = match upgrade.await.map(hyper_util::rt::TokioIo::new) {
            Ok(u) => u,
            Err(e) => {
                save_record(
                    &p,
                    &record_id,
                    "completed",
                    "CONNECT",
                    &target,
                    502,
                    began.elapsed().as_millis(),
                    &e.to_string(),
                    String::new(),
                    String::new(),
                    false,
                    true,
                )
                .await;
                return;
            }
        };
        let acceptor = match app.mitm.acceptor_for(&target) {
            Ok(a) => a,
            Err(e) => {
                save_record(
                    &p,
                    &record_id,
                    "completed",
                    "CONNECT",
                    &target,
                    502,
                    began.elapsed().as_millis(),
                    &format!("生成站点证书失败: {e}"),
                    String::new(),
                    String::new(),
                    false,
                    true,
                )
                .await;
                return;
            }
        };
        let tls = match acceptor.accept(io).await {
            Ok(t) => t,
            Err(e) => {
                save_record(
                    &p,
                    &record_id,
                    "completed",
                    "CONNECT",
                    &target,
                    502,
                    began.elapsed().as_millis(),
                    &format!("客户端 TLS 握手失败: {e}"),
                    String::new(),
                    "客户端未导入网关 CA 或不支持的 TLS 参数".into(),
                    false,
                    true,
                )
                .await;
                return;
            }
        };
        save_record(
            &p,
            &record_id,
            "active",
            "CONNECT",
            &target,
            200,
            0,
            "",
            String::new(),
            "HTTPS 已解密，内层请求单独记录".into(),
            false,
            true,
        )
        .await;
        let service = hyper_util::service::TowerToHyperService::new(mitm_router(p.clone()));
        // 解密后的明文流同样捕获请求头原文（与外层连接共享队列，FIFO 对应请求顺序）。
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(
                hyper_util::rt::TokioIo::new(rawhead::RawCapture::new(tls, p.heads.clone())),
                service,
            )
            .with_upgrades()
            .await;
        save_record(
            &p,
            &record_id,
            "completed",
            "CONNECT",
            &target,
            200,
            began.elapsed().as_millis(),
            "",
            String::new(),
            "HTTPS 隧道结束".into(),
            false,
            true,
        )
        .await;
    });
    if let Some(runs) = runs_app.runs.lock().await.get_mut(&project) {
        runs.retain(|task| !task.is_finished());
        runs.push(task);
    }
    StatusCode::OK.into_response()
}
fn mitm_router(p: Proxy) -> Router {
    Router::new().fallback(mitm_http).with_state(p)
}
// 解密后的内层请求：origin-form URI 结合 Host 头重建绝对地址。
pub(super) async fn mitm_http(State(p): State<Proxy>, req: axum::extract::Request) -> Response {
    let host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let uri = req.uri().to_string();
    let target = if uri.starts_with("http://") || uri.starts_with("https://") {
        uri.clone()
    } else {
        let path = if uri.starts_with('/') {
            uri.clone()
        } else {
            format!("/{uri}")
        };
        format!("https://{host}{path}")
    };
    if target.len() > 8192 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let began = Instant::now();
    let method = req.method().to_string();
    let record_id = uuid::Uuid::new_v4().to_string();
    // 内层请求在解密流上捕获原文（origin-form 目标与原始字节一致）。
    let head_text = head_text(&p, &method, &uri, req.headers());
    save_record(
        &p,
        &record_id,
        "connecting",
        &method,
        &target,
        0,
        0,
        "",
        head_text.clone(),
        "正在建立上游连接".into(),
        false,
        false,
    )
    .await;
    let client = p.app.client.clone();
    forward_http(p, req, record_id, target, began, head_text, client).await
}
// 公共转发内核：明文 HTTP 代理与 MITM 内层共用，负责上游转发、流式回传与捕获。
