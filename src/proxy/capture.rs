// 流量落库与检索元数据派生：标题提取与头/正文小写检索 blob。
use super::Proxy;
use crate::*;

pub(super) async fn save_record(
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
    // 报文正文直接入 bodies 表（原始字节，与 flows 同库）：单库存储、
    // 事务一致，且切换 PostgreSQL 时正文随库走。旧 captures/*.json 由启动
    // 导入器迁移后删除（见 main.rs import_captures）。
    let request_bytes = request.as_bytes().to_vec();
    let response_bytes = response.as_bytes().to_vec();
    let result: Result<()> = async {
        p.app.db.read().await.upsert_body(id, &request_bytes, &response_bytes, "").await?;
        // 检索元数据仅在完成态派生：中间态先落空串，完成时随 upsert 覆盖。
        // search_url/search_title 为 Rust 全 Unicode 小写副本，供 u"/t" 检索
        // 跨后端一致（SQLite 的 SQL lower() 仅 ASCII）。
        let (title, search_head, search_body) = if state == "completed" {
            derive_meta(&request, &response)
        } else {
            (String::new(), String::new(), String::new())
        };
        let search_url = url.to_lowercase();
        let search_title = title.to_lowercase();
        p.app.db.read().await.execute(
            "INSERT INTO flows(id,project,created_at,method,url,status,duration_ms,error,truncated,state,wrapped,title,search_head,search_body,search_url,search_title) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,duration_ms=excluded.duration_ms,error=excluded.error,truncated=excluded.truncated,state=excluded.state,title=excluded.title,search_head=excluded.search_head,search_body=excluded.search_body,search_url=excluded.search_url,search_title=excluded.search_title",
            &[Val::s(id), Val::s(&p.project), Val::i(now()), Val::s(method), Val::s(url), Val::i(status as i64), Val::i(elapsed as i64), Val::s(error), Val::i(truncated as i64), Val::s(state), Val::i(wrapped as i64), Val::s(title), Val::s(search_head), Val::s(search_body), Val::s(search_url), Val::s(search_title)],
        ).await?;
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
// —— 检索元数据派生：报文文本为 "…\n{头}\n\n{正文}" —— //
fn split_sections(packet: &str) -> (&str, &str) {
    packet.split_once("\n\n").unwrap_or((packet, ""))
}
fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
fn decode_entities(s: &str) -> String {
    [
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&apos;", "'"),
        ("&nbsp;", " "),
        // &amp; 放最后：先解其他实体再解 &amp;，保证 &amp;lt; 单次解码为 &lt; 而非 <。
        ("&amp;", "&"),
    ]
    .iter()
    .fold(s.to_string(), |acc, (a, b)| acc.replace(a, b))
}
// ASCII 大小写不敏感查找；位置在原文与检索副本间一一对应，避免 to_lowercase 变长偏移。
fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > hay.len() {
        return None;
    }
    hay.as_bytes()
        .windows(n.len())
        .position(|w| w.eq_ignore_ascii_case(n))
}
// 页面标题：取响应正文首个 <title>…</title>，去内嵌标签与空白，限 200 字符。
fn extract_title(body: &str) -> String {
    let hay: String = body.chars().take(8192).collect();
    let Some(start) = find_ci(&hay, "<title") else {
        return String::new();
    };
    let Some(gt) = find_ci(&hay[start..], ">").map(|i| i + start + 1) else {
        return String::new();
    };
    let end = find_ci(&hay[gt..], "</title>")
        .map(|i| i + gt)
        .unwrap_or_else(|| gt + hay.len().saturating_sub(gt).min(200));
    let raw: String = hay[gt..end.min(hay.len())]
        .chars()
        .filter(|&c| c != '<')
        .collect();
    let title = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    clip(&decode_entities(&title), 200)
}
pub(crate) fn derive_meta(request: &str, response: &str) -> (String, String, String) {
    let (req_head, req_body) = split_sections(request);
    let (resp_head, resp_body) = split_sections(response);
    let title = extract_title(resp_body);
    let head = format!("{}\n{}", clip(req_head, 4096), clip(resp_head, 4096)).to_lowercase();
    let body = format!("{}\n{}", clip(req_body, 8192), clip(resp_body, 8192)).to_lowercase();
    (title, head, body)
}
