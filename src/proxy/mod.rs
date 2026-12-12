// 代理入口：监听管理与单端口多协议分流（HTTP(S) 代理 + SOCKS5 首字节嗅探）。
pub(crate) mod capture;
pub(crate) mod http;
mod inner;
pub(crate) mod mitm;
pub(crate) mod socks;
use crate::*;
use http::proxy_http;
use socks::socks_connection;

pub(super) use capture::derive_meta; // history.rs 经 proxy::derive_meta 引用

#[derive(Clone)]
struct Proxy {
    app: Shared,
    project: String,
    username: String,
    password: String,
    mitm: bool,
    // 连接级请求头原文队列：由 rawhead::RawCapture 在 hyper 解析前写入。
    heads: rawhead::HeadQueue,
}
pub(super) async fn start_proxy(a: Shared, id: &str) -> Result<()> {
    let mut runs = a.runs.lock().await;
    if runs.contains_key(id) {
        return Ok(());
    }
    let r: ProjectRow =
        a.db.read()
            .await
            .fetch_one("SELECT * FROM projects WHERE id=?", &[Val::s(id)])
            .await?;
    // 项目级监听地址优先（bind_addr），留空跟随全局 --proxy-bind。
    let bind = r
        .bind_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| a.bind.clone());
    let http = TcpListener::bind((bind.as_str(), r.http_port as u16)).await?;
    let p = Proxy {
        app: a.clone(),
        project: id.into(),
        username: r.username,
        password: decrypt(&a, &r.password)?,
        mitm: r.mitm != 0,
        heads: rawhead::new_queue(),
    };
    a.db.read()
        .await
        .execute("UPDATE projects SET desired=1 WHERE id=?", &[Val::s(id)])
        .await?;
    let p1 = p.clone();
    let t1 = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            // 单端口多协议：peek 首字节判断 SOCKS5(0x05)，其余按 HTTP 代理（含 CONNECT）处理。
            tokio::select! {r=http.accept()=>{match r{Ok((socket,_))=>{let p=p1.clone();tasks.spawn(async move{let mut first=[0u8;1];if let Ok(_)=socket.peek(&mut first).await{if first[0]==5{if let Err(e)=socks_connection(p,socket).await{eprintln!("SOCKS connection: {e}");}}else{let pc=Proxy{heads:rawhead::new_queue(),..p.clone()};let service=hyper_service(pc.clone());let io=hyper_util::rt::TokioIo::new(rawhead::RawCapture::new(socket,pc.heads.clone()));let service=hyper_util::service::TowerToHyperService::new(service);let _=hyper::server::conn::http1::Builder::new().serve_connection(io,service).with_upgrades().await;}}});},Err(_)=>break}},_=tasks.join_next(),if !tasks.is_empty()=>{}}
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
fn head_text(p: &Proxy, method: &str, raw_target: &str, headers: &HeaderMap) -> String {
    match rawhead::take_for(&p.heads, method, raw_target) {
        Some(raw) => render_head(&raw),
        // 兜底同样以单个换行收尾，与原文路径一致：头/正文恰一个空行。
        None => format!(
            "{method} {raw_target} HTTP/1.1\n{}\n",
            safe_headers(headers)
        ),
    }
}
// 展示用请求头原文：剔除代理认证头，\r\n 统一为 \n。
// 输出以单个换行结尾（头部块的收尾），调用方以「{head}\n{正文}」拼接，
// 最终展示与 Yakit 一致：头部行之间恰好一个空行分隔正文。
pub(super) fn render_head(raw: &str) -> String {
    let kept: Vec<&str> = raw
        .lines()
        .filter(|l| {
            !l.trim()
                .to_ascii_lowercase()
                .starts_with("proxy-authorization:")
        })
        .collect();
    let mut out = kept.join("\n");
    // lines() 会吃掉全部尾部换行；窗口本以 \r\n\r\n 结尾时补一个空行，
    // 而它产生的空行元素已贡献了一个 —— 两者合计恰好一个换行结尾。
    while out.ends_with('\n') {
        out.pop();
    }
    if raw.ends_with("\r\n\r\n") || raw.ends_with("\n\n") {
        out.push('\n');
    }
    out
}
// CONNECT 隧道：项目开启 MITM 时解密，否则原样转发。
// 头部名常规大小写（content-type → Content-Type）。http crate 解析后仅保留小写，
// 上游原始大小写经 reqwest 不可得，按惯例重建展示。
fn canonical_name(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}
pub(super) fn safe_headers(h: &HeaderMap) -> String {
    h.iter()
        .filter(|(k, _)| k.as_str() != "proxy-authorization")
        .map(|(k, v)| {
            format!(
                "{}: {}",
                canonical_name(k.as_str()),
                v.to_str().unwrap_or("[binary]")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
