use super::*;

#[derive(Clone)]
struct Proxy {
    app: Shared,
    project: String,
    username: String,
    password: String,
    mitm: bool,
}
pub(super) async fn start_proxy(a: Shared, id: &str) -> Result<()> {
    let mut runs = a.runs.lock().await;
    if runs.contains_key(id) {
        return Ok(());
    }
    let r = sqlx::query("SELECT * FROM projects WHERE id=?")
        .bind(id)
        .fetch_one(&a.db)
        .await?;
    // 项目级监听地址优先（bind_addr），留空跟随全局 --proxy-bind。
    let bind = r
        .try_get::<String, _>("bind_addr")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| a.bind.clone());
    let http = TcpListener::bind((bind.as_str(), r.get::<i64, _>("http_port") as u16)).await?;
    let p = Proxy {
        app: a.clone(),
        project: id.into(),
        username: r.get("username"),
        password: decrypt(&a, &r.get::<String, _>("password"))?,
        mitm: r.get::<i64, _>("mitm") != 0,
    };
    sqlx::query("UPDATE projects SET desired=1 WHERE id=?")
        .bind(id)
        .execute(&a.db)
        .await?;
    let p1 = p.clone();
    let t1 = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            // 单端口多协议：peek 首字节判断 SOCKS5(0x05)，其余按 HTTP 代理（含 CONNECT）处理。
            tokio::select! {r=http.accept()=>{match r{Ok((socket,_))=>{let p=p1.clone();tasks.spawn(async move{let mut first=[0u8;1];if let Ok(_)=socket.peek(&mut first).await{if first[0]==5{if let Err(e)=socks_connection(p,socket).await{eprintln!("SOCKS connection: {e}");}}else{let service=hyper_service(p);let io=hyper_util::rt::TokioIo::new(socket);let service=hyper_util::service::TowerToHyperService::new(service);let _=hyper::server::conn::http1::Builder::new().serve_connection(io,service).with_upgrades().await;}}});},Err(_)=>break}},_=tasks.join_next(),if !tasks.is_empty()=>{}}
        }
    });
    runs.insert(id.into(), vec![t1]);
    Ok(())
}
fn hyper_service(p: Proxy) -> Router {
    Router::new().fallback(proxy_http).with_state(p)
}
fn proxy_ok(p: &Proxy, headers: &HeaderMap) -> bool {
    headers
        .get("proxy-authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
        .and_then(|s| STANDARD.decode(s).ok())
        .map(|b| b == format!("{}:{}", p.username, p.password).as_bytes())
        .unwrap_or(false)
}
async fn save_record(
    p: &Proxy,
    id: &str,
    state: &str,
    method: &str,
    url: &str,
    status: u16,
    elapsed: u128,
    error: &str,
    request: String,
    response: String,
    truncated: bool,
    wrapped: bool,
) {
    let path = p.app.dir.join("captures").join(format!("{id}.json"));
    let result: Result<()> = async {
        tokio::fs::write(
            path.with_extension("tmp"),
            serde_json::to_vec(&json!({"request":request,"response":response}))?,
        )
        .await?;
        tokio::fs::rename(path.with_extension("tmp"), &path).await?;
        sqlx::query("INSERT INTO flows(id,project,created_at,method,url,status,duration_ms,error,truncated,state,wrapped) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,duration_ms=excluded.duration_ms,error=excluded.error,truncated=excluded.truncated,state=excluded.state")
            .bind(id)
            .bind(&p.project)
            .bind(now())
            .bind(method)
            .bind(url)
            .bind(status as i64)
            .bind(elapsed as i64)
            .bind(error)
            .bind(truncated as i64)
            .bind(state)
            .bind(wrapped as i64)
            .execute(&p.app.db)
            .await?;
        Ok(())
    }
    .await;
    if let Err(e) = result {
        eprintln!("capture failure: {e}")
    }
    // 无论成功失败都广播一次事件，前端据此实时拉取。
    let _ = p.app.hub.send((
        p.project.clone(),
        json!({"id":id,"created_at":now(),"method":method,"url":url,"status":status,"duration_ms":elapsed as i64,"error":error,"truncated":truncated,"state":state}),
    ));
}
pub(super) fn hop(name: &str) -> bool {
    matches!(
        name,
        "proxy-authorization"
            | "proxy-authenticate"
            | "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
    )
}
async fn proxy_http(State(p): State<Proxy>, req: axum::extract::Request) -> Response {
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
    save_record(
        &p,
        &record_id,
        "connecting",
        &method,
        &target,
        0,
        0,
        "",
        safe_headers(req.headers()),
        "正在建立上游连接".into(),
        false,
        method == "CONNECT" && p.mitm,
    )
    .await;
    if method == "CONNECT" {
        return connect(p, req, record_id, target, began).await;
    }
    forward_http(p, req, record_id, target, began).await
}
// CONNECT 隧道：项目开启 MITM 时解密，否则原样转发。
async fn connect(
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
async fn mitm_connect(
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
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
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
async fn mitm_http(State(p): State<Proxy>, req: axum::extract::Request) -> Response {
    let host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let uri = req.uri().to_string();
    let target = if uri.starts_with("http://") || uri.starts_with("https://") {
        uri
    } else {
        let path = if uri.starts_with('/') {
            uri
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
    save_record(
        &p,
        &record_id,
        "connecting",
        &method,
        &target,
        0,
        0,
        "",
        safe_headers(req.headers()),
        "正在建立上游连接".into(),
        false,
        false,
    )
    .await;
    forward_http(p, req, record_id, target, began).await
}
// 公共转发内核：明文 HTTP 代理与 MITM 内层共用，负责上游转发、流式回传与捕获。
async fn forward_http(
    p: Proxy,
    req: axum::extract::Request,
    record_id: String,
    target: String,
    began: Instant,
) -> Response {
    let method = req.method().to_string();
    let parsed = match url::Url::parse(&target) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let headers = req.headers().clone();
    let mut builder = p.app.client.request(req.method().clone(), parsed);
    for (k, v) in &headers {
        if !hop(k.as_str()) {
            builder = builder.header(k, v);
        }
    }
    // Request bodies are streamed; only the bounded prefix is retained for inspection.
    let request_prefix = Arc::new(Mutex::new(Vec::new()));
    let prefix = request_prefix.clone();
    let mut incoming = req.into_body().into_data_stream();
    let body_stream = async_stream::stream! {while let Some(chunk)=incoming.next().await{if let Ok(ref bytes)=chunk{let mut buf=prefix.lock().await;let count=(1024*1024-buf.len()).min(bytes.len());buf.extend_from_slice(&bytes[..count]);}yield chunk;}};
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
                let mut captured = Vec::new();
                let mut total = 0;
                let mut error = String::new();
                while let Some(chunk) = stream.next().await {
                    if let Ok(ref bytes) = chunk {
                        total += bytes.len();
                        let count = (1024 * 1024 - captured.len()).min(bytes.len());
                        captured.extend_from_slice(&bytes[..count]);
                    } else if let Err(ref e) = chunk {
                        error = e.to_string();
                    }
                    if sender.send(chunk).await.is_err() {
                        error = "客户端结束读取".into();
                        break;
                    }
                }
                let request = format!(
                    "{method} {target} HTTP/1.1\n{}\n\n{}",
                    safe_headers(&headers),
                    String::from_utf8_lossy(&request_prefix.lock().await)
                );
                let response = format!(
                    "HTTP {}\n{}\n\n{}",
                    status.as_u16(),
                    safe_headers(&rh),
                    String::from_utf8_lossy(&captured)
                );
                save_record(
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
                    total > captured.len(),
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
            let request = format!(
                "{method} {target} HTTP/1.1\n{}\n\n{}",
                safe_headers(&headers),
                String::from_utf8_lossy(&request_prefix.lock().await)
            );
            save_record(
                &p,
                &record_id,
                "completed",
                &method,
                &target,
                502,
                began.elapsed().as_millis(),
                &message,
                request,
                String::new(),
                false,
                false,
            )
            .await;
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}
pub(super) fn safe_headers(h: &HeaderMap) -> String {
    h.iter()
        .filter(|(k, _)| k.as_str() != "proxy-authorization")
        .map(|(k, v)| format!("{k}: {}", v.to_str().unwrap_or("[binary]")))
        .collect::<Vec<_>>()
        .join("\n")
}
async fn socks_connection(p: Proxy, mut socket: TcpStream) -> Result<()> {
    let began = Instant::now();
    let version = socket.read_u8().await?;
    anyhow::ensure!(version == 5, "SOCKS version");
    let n = socket.read_u8().await?;
    let mut methods = vec![0; n as usize];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&2) {
        socket.write_all(&[5, 255]).await?;
        return Ok(());
    }
    socket.write_all(&[5, 2]).await?;
    anyhow::ensure!(socket.read_u8().await? == 1, "auth version");
    let n = socket.read_u8().await?;
    let mut user = vec![0; n as usize];
    socket.read_exact(&mut user).await?;
    let n = socket.read_u8().await?;
    let mut password = vec![0; n as usize];
    socket.read_exact(&mut password).await?;
    if user != p.username.as_bytes() || password != p.password.as_bytes() {
        socket.write_all(&[1, 1]).await?;
        return Ok(());
    }
    socket.write_all(&[1, 0]).await?;
    let mut head = [0; 4];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 1 || head[2] != 0 {
        socket.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let host = match head[3] {
        1 => {
            let mut b = [0; 4];
            socket.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        3 => {
            let n = socket.read_u8().await?;
            let mut b = vec![0; n as usize];
            socket.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        4 => {
            let mut b = [0; 16];
            socket.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => anyhow::bail!("address type"),
    };
    let port = socket.read_u16().await?;
    let target = format!("{host}:{port}");
    let record_id = uuid::Uuid::new_v4().to_string();
    save_record(
        &p,
        &record_id,
        "connecting",
        "SOCKS5",
        &target,
        0,
        0,
        "",
        String::new(),
        "正在建立 TCP 连接".into(),
        false,
        false,
    )
    .await;
    match TcpStream::connect((host.as_str(), port)).await {
        Ok(mut remote) => {
            save_record(
                &p,
                &record_id,
                "active",
                "SOCKS5",
                &target,
                200,
                0,
                "",
                String::new(),
                "TCP 连接中，仅记录连接信息".into(),
                false,
                false,
            )
            .await;
            socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let result = tokio::io::copy_bidirectional(&mut socket, &mut remote).await;
            save_record(
                &p,
                &record_id,
                "completed",
                "SOCKS5",
                &target,
                200,
                began.elapsed().as_millis(),
                &result.err().map(|e| e.to_string()).unwrap_or_default(),
                String::new(),
                "TCP 转发，仅连接记录".into(),
                false,
                false,
            )
            .await
        }
        Err(e) => {
            socket.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            save_record(
                &p,
                &record_id,
                "completed",
                "SOCKS5",
                &target,
                502,
                began.elapsed().as_millis(),
                &e.to_string(),
                String::new(),
                String::new(),
                false,
                false,
            )
            .await
        }
    }
    Ok(())
}
