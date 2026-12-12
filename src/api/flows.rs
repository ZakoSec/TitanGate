// 流量查询 API：列表/详情、CA 证书与 WebSocket 实时事件。
use crate::*;
use axum::{
    extract::{
        ws::{Message, WebSocketUpgrade},
        Path, State,
    },
    http::HeaderMap,
    Json,
};
use serde_json::json;
use store::Val;

pub(super) async fn ca(State(a): State<Shared>, h: HeaderMap) -> ApiResult {
    cookie_username(&a, &h)?;
    Ok(Json(
        json!({"pem":a.mitm.pem,"fingerprint":a.mitm.fingerprint}),
    ))
}
// WebSocket 实时推送：认证与项目归属校验通过后升级，按项目过滤广播流量事件。
pub(super) async fn ws_events(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let db = a.db.read().await;
    owned_db(&a, &db, &h, &id).await?;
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
pub(super) async fn flows(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let db = a.db.read().await;
    owned_db(&a, &db, &h, &id).await?;
    let rows: Vec<FlowRow> = db
        .fetch_all(
            "SELECT * FROM flows WHERE project=? AND wrapped=0 ORDER BY created_at DESC,id DESC LIMIT 100",
            &[Val::s(&id)],
        )
        .await?;
    Ok(Json(Value::Array(rows.iter().map(flow_json).collect())))
}
pub(super) async fn flow(
    State(a): State<Shared>,
    h: HeaderMap,
    Path((id, f)): Path<(String, String)>,
) -> ApiResult {
    let db = a.db.read().await;
    owned_db(&a, &db, &h, &id).await?;
    let r: FlowRow = db
        .fetch_optional(
            "SELECT * FROM flows WHERE project=? AND id=?",
            &[Val::s(&id), Val::s(&f)],
        )
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "流量不存在".into()))?;
    let mut v = flow_json(&r);
    // 正文随行存于 bodies 表（原始字节），单查询返回。
    let row = db
        .read_body(&f)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "正文缺失".into()))?;
    v["request_utf8"] = std::str::from_utf8(&row.request).is_ok().into();
    v["response_utf8"] = std::str::from_utf8(&row.response).is_ok().into();
    v["request_base64"] = STANDARD.encode(&row.request).into();
    v["response_base64"] = STANDARD.encode(&row.response).into();
    v["request"] = String::from_utf8_lossy(&row.request).into_owned().into();
    v["response"] = String::from_utf8_lossy(&row.response).into_owned().into();
    if !row.replay_of.is_empty() {
        v["replay_of"] = row.replay_of.clone().into();
    }
    Ok(Json(v))
}
