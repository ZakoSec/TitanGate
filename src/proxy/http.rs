// 明文 HTTP 代理与 CONNECT 隧道（不解密分支）、公共转发内核。
use super::capture::{save_bytes_record, save_record};
use super::mitm::mitm_connect;

use super::{head_text, hop, proxy_ok, safe_headers, Proxy};
use crate::*;
use axum::extract::State;

pub(super) async fn proxy_http(State(p): State<Proxy>, req: axum::extract::Request) -> Response {
    if !proxy_ok(&p, req.headers()) {
        return (
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            [("proxy-authenticate", "Basic realm=\"TitanGate\"")],
        )
            .into_response();
    }
    let began = Instant::now();
    let method = req.method().to_string();
    let target = req.uri().to_string();
    let record_id = uuid::Uuid::new_v4().to_string();
    let head_text = head_text(&p, &method, &target, req.headers());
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
        method == "CONNECT" && p.mitm,
    )
    .await;
    if method == "CONNECT" {
        return connect(p, req, record_id, target, began).await;
    }
    let client = p.app.client.clone();
    forward_http(p, req, record_id, target, began, head_text, client).await
}
// 展示用请求头原文：优先连接层捕获的原始字节（保持大小写），
// 校验请求行匹配当前请求防止错配；缺失时退回解析后的规范化拼接。
pub(super) async fn connect(
    p: Proxy,
    mut req: axum::extract::Request,
    record_id: String,
    target: String,
    began: Instant,
) -> Response {
    if req.uri().authority().is_none() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if p.mitm {
        return mitm_connect(p, record_id, target, req, began).await;
    }
    match TcpStream::connect(&target).await {
        Ok(mut remote) => {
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
                "加密隧道连接中，正文未解密".into(),
                false,
                false,
            )
            .await;
            let upgrade = hyper::upgrade::on(&mut req);
            let project = p.project.clone();
            let a = p.app.clone();
            let join = tokio::spawn(async move {
                let error = match upgrade.await {
                    Ok(u) => {
                        let mut u = hyper_util::rt::TokioIo::new(u);
                        tokio::io::copy_bidirectional(&mut u, &mut remote)
                            .await
                            .err()
                            .map(|e| e.to_string())
                            .unwrap_or_default()
                    }
                    Err(e) => e.to_string(),
                };
                save_record(
                    &p,
                    &record_id,
                    "completed",
                    "CONNECT",
                    &target,
                    200,
                    began.elapsed().as_millis(),
                    &error,
                    String::new(),
                    "加密隧道，正文未解密".into(),
                    false,
                    false,
                )
                .await;
            });
            if let Some(runs) = a.runs.lock().await.get_mut(&project) {
                runs.retain(|task| !task.is_finished());
                runs.push(join)
            }
            return StatusCode::OK.into_response();
        }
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
                false,
            )
            .await;
            return StatusCode::BAD_GATEWAY.into_response();
        }
    }
}
// MITM：向客户端回 200 后，用 CA 签发的站点证书与客户端完成 TLS，内层按 HTTP 解析并逐条记录。
pub(super) async fn forward_http(
    p: Proxy,
    req: axum::extract::Request,
    record_id: String,
    target: String,
    began: Instant,
    head_text: String,
    client: reqwest::Client,
) -> Response {
    let method = req.method().to_string();
    let parsed = match url::Url::parse(&target) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let headers = req.headers().clone();
    let mut builder = client.request(req.method().clone(), parsed);
    for (k, v) in &headers {
        if !hop(k.as_str()) {
            builder = builder.header(k, v);
        }
    }
    // Request bodies are streamed; only the bounded prefix is retained for inspection.
    let request_prefix = Arc::new(Mutex::new(BodyCapture::default()));
    let prefix = request_prefix.clone();
    let mut incoming = req.into_body().into_data_stream();
    let body_stream = async_stream::stream! {while let Some(chunk)=incoming.next().await{if let Ok(ref bytes)=chunk{let mut buf=prefix.lock().await;buf.push(bytes);}yield chunk;}};
    match builder
        .body(reqwest::Body::wrap_stream(body_stream))
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            let rh = resp.headers().clone();
            let mut out = Response::builder().status(status);
            for (k, v) in &rh {
                if !hop(k.as_str()) {
                    out = out.header(k, v)
                }
            }
            let mut stream = resp.bytes_stream();
            let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
            let app = p.app.clone();
            let project = p.project.clone();
            let task = tokio::spawn(async move {
                let mut captured = BodyCapture::default();
                let mut error = String::new();
                while let Some(chunk) = stream.next().await {
                    if let Ok(ref bytes) = chunk {
                        captured.push(bytes);
                    } else if let Err(ref e) = chunk {
                        error = e.to_string();
                    }
                    if sender.send(chunk).await.is_err() {
                        error = "客户端结束读取".into();
                        break;
                    }
                }
                let req_capture = request_prefix.lock().await;
                let request = packet_bytes(&format!("{head_text}\n"), &req_capture.bytes);
                // Heads are reconstructed after reqwest parsing; body bytes remain unchanged.
                let response = packet_bytes(
                    &format!(
                        "HTTP/1.1 {} {}\n{}\n\n",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or(""),
                        safe_headers(&rh)
                    ),
                    &captured.bytes,
                );
                save_bytes_record(
                    &p,
                    &record_id,
                    "completed",
                    &method,
                    &target,
                    status.as_u16(),
                    began.elapsed().as_millis(),
                    &error,
                    request,
                    response,
                    req_capture.truncated,
                    captured.truncated,
                    false,
                )
                .await;
            });
            if let Some(tasks) = app.runs.lock().await.get_mut(&project) {
                tasks.retain(|t| !t.is_finished());
                tasks.push(task);
            } else {
                task.abort();
            }
            let output =
                async_stream::stream! {while let Some(chunk)=receiver.recv().await {yield chunk;}};
            out.body(Body::from_stream(output)).unwrap()
        }
        Err(e) => {
            // anyhow 的 alternate 格式会展开错误原因链（如上游证书校验失败的具体原因）。
            let message = format!("{:#}", anyhow::Error::new(e));
            // 上游失败也保留已收到的请求（MITM 场景下这是解密后的明文）。
            let req_capture = request_prefix.lock().await;
            let request = packet_bytes(&format!("{head_text}\n"), &req_capture.bytes);
            save_bytes_record(
                &p,
                &record_id,
                "completed",
                &method,
                &target,
                502,
                began.elapsed().as_millis(),
                &message,
                request,
                Vec::new(),
                req_capture.truncated,
                false,
                false,
            )
            .await;
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

// Keep only a bounded prefix without converting binary bodies to text.
#[derive(Default)]
struct BodyCapture {
    bytes: Vec<u8>,
    truncated: bool,
}
impl BodyCapture {
    fn push(&mut self, chunk: &[u8]) {
        let keep = (1024 * 1024 - self.bytes.len()).min(chunk.len());
        self.bytes.extend_from_slice(&chunk[..keep]);
        self.truncated |= keep < chunk.len();
    }
}
pub(crate) fn packet_bytes(head: &str, body: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(head.len() + body.len());
    packet.extend_from_slice(head.as_bytes());
    packet.extend_from_slice(body);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capture_keeps_binary_and_marks_only_excess() {
        let mut capture = BodyCapture::default();
        capture.push(&[0xff, 0, 0x80]);
        assert_eq!(
            packet_bytes("head\n\n", &capture.bytes),
            b"head\n\n\xff\0\x80"
        );
        capture.push(&vec![42; 1024 * 1024 - 3]);
        assert!(!capture.truncated);
        capture.push(&[43]);
        assert!(capture.truncated);
        assert_eq!(capture.bytes.len(), 1024 * 1024);
    }
}
