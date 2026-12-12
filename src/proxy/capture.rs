// 流量落库与检索元数据派生：标题提取与头/正文小写检索 blob。
// 写入经内存有界队列攒批，由后台 flusher 单事务批量写库并做保留淘汰。
use super::Proxy;
use crate::*;
use std::collections::VecDeque;

/// 待落库流量记录（save_record 入队，write_batch 单事务批量写库）。
pub(super) struct PendingRecord {
    id: String,
    project: String,
    state: String,
    method: String,
    url: String,
    status: u16,
    elapsed: u128,
    error: String,
    request: Vec<u8>,
    response: Vec<u8>,
    truncated: bool,
    wrapped: bool,
    title: String,
    search_head: String,
    search_body: String,
    search_url: String,
    search_title: String,
}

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
    let (title, search_head, search_body) = if state == "completed" {
        derive_meta(&request, &response)
    } else {
        (String::new(), String::new(), String::new())
    };
    queue_capture(PendingRecord {
        id: id.to_string(),
        project: p.project.clone(),
        state: state.to_string(),
        method: method.to_string(),
        url: url.to_string(),
        status,
        elapsed,
        error: error.to_string(),
        request: request.into_bytes(),
        response: response.into_bytes(),
        truncated,
        wrapped,
        title: title.clone(),
        search_head,
        search_body,
        search_url: url.to_lowercase(),
        search_title: title.to_lowercase(),
    })
    .await;
    // 无论成功失败都广播一次事件，前端据此实时拉取。
    let _ = p.app.hub.send((
        p.project.clone(),
        json!({"id":id,"created_at":now(),"method":method,"url":url,"status":status,"duration_ms":elapsed as i64,"error":error,"truncated":truncated,"state":state}),
    ));
}

// —— 批量落库队列：内存有界队列 + 后台刷写 —— //
// 高并发下每请求两个大事务会顶满 SQLite 单写锁：攒批后单事务写 N 条，
// 既削峰又保证 flows+bodies 成对原子。队列满时丢最旧（保新弃旧，代理转发不受影响）。
const QUEUE_MAX: usize = 8192;
const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);
// 每项目保留的最大流量条数：批量提交后按项目淘汰更旧行（flows+bodies 同事务）。
const RETAIN_PER_PROJECT: i64 = 20_000;

async fn queue_capture(rec: PendingRecord) {
    let mut q = capture_queue().lock().await;
    if q.len() >= QUEUE_MAX {
        // 队列满：丢最旧腾位（旧记录本就会被保留策略淘汰）。
        q.pop_front();
    }
    q.push_back(rec);
}

// 后台刷写：每 FLUSH_INTERVAL 一拍，队列有多少写多少——
// 低流量至多延迟 500ms 落库；高并发时一拍天然合并 500ms 窗口内的突发为单事务。
pub(crate) async fn flusher(app: std::sync::Weak<App>) {
    let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
    loop {
        ticker.tick().await;
        let batch: Vec<PendingRecord> = capture_queue().lock().await.drain(..).collect();
        if batch.is_empty() {
            continue;
        }
        if let Some(app) = app.upgrade() {
            write_batch(&app, &batch).await;
        }
    }
}

// 单事务写一批：bodies/flows 成对；随后对涉及项目做保留淘汰（另一事务）。
async fn write_batch(app: &App, batch: &[PendingRecord]) {
    if batch.is_empty() {
        return;
    }
    let mut stmts: Vec<(String, Vec<Val>)> = Vec::with_capacity(batch.len() * 2);
    for r in batch {
        stmts.push((
            "INSERT INTO bodies(flow_id,request,response,replay_of) VALUES(?,?,?,'') ON CONFLICT(flow_id) DO UPDATE SET request=excluded.request,response=excluded.response".into(),
            vec![Val::s(&r.id), Val::B(r.request.clone()), Val::B(r.response.clone())],
        ));
        stmts.push((
            "INSERT INTO flows(id,project,created_at,method,url,status,duration_ms,error,truncated,state,wrapped,title,search_head,search_body,search_url,search_title) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,duration_ms=excluded.duration_ms,error=excluded.error,truncated=excluded.truncated,state=excluded.state,title=excluded.title,search_head=excluded.search_head,search_body=excluded.search_body,search_url=excluded.search_url,search_title=excluded.search_title".into(),
            vec![
                Val::s(&r.id),
                Val::s(&r.project),
                Val::i(now()),
                Val::s(&r.method),
                Val::s(&r.url),
                Val::i(r.status as i64),
                Val::i(r.elapsed as i64),
                Val::s(&r.error),
                Val::i(r.truncated as i64),
                Val::s(&r.state),
                Val::i(r.wrapped as i64),
                Val::s(&r.title),
                Val::s(&r.search_head),
                Val::s(&r.search_body),
                Val::s(&r.search_url),
                Val::s(&r.search_title),
            ],
        ));
    }
    let projects: Vec<String> = batch.iter().map(|r| r.project.clone()).collect();
    if let Err(e) = app.db.read().await.with_tx(&stmts).await {
        eprintln!("capture batch write failed ({e}); {} 条丢弃", batch.len());
        return;
    }
    prune_projects(app, &projects).await;
}

// 按项目保留策略淘汰：flows 超 RETAIN_PER_PROJECT 时删最旧行，bodies 随行同事务。
async fn prune_projects(app: &App, projects: &[String]) {
    for project in projects {
        let excess: Vec<(String,)> = app
            .db
            .read()
            .await
            .fetch_all(
                "SELECT id FROM flows WHERE project=? ORDER BY created_at DESC,id DESC LIMIT -1 OFFSET ?",
                &[Val::s(project), Val::i(RETAIN_PER_PROJECT)],
            )
            .await
            .unwrap_or_default();
        if excess.is_empty() {
            continue;
        }
        let mut stmts = Vec::with_capacity(excess.len() * 2);
        for (id,) in &excess {
            stmts.push((
                "DELETE FROM bodies WHERE flow_id=?".to_string(),
                vec![Val::s(id)],
            ));
            stmts.push(("DELETE FROM flows WHERE id=?".to_string(), vec![Val::s(id)]));
        }
        if let Err(e) = app.db.read().await.with_tx(&stmts).await {
            eprintln!("retention prune failed for {project}: {e}");
        }
    }
}

// 进程级单例（lazy）：队列与刷写信号，避免给 App 加生命周期相关的字段。
fn capture_queue() -> &'static Mutex<VecDeque<PendingRecord>> {
    static Q: std::sync::OnceLock<Mutex<VecDeque<PendingRecord>>> = std::sync::OnceLock::new();
    Q.get_or_init(|| Mutex::new(VecDeque::new()))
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

// —— 单元测试：实体解码顺序（&amp; 最后替换，防 &amp;lt; 双重解码）—— //
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entity_decode_order() {
        // 常规实体
        assert_eq!(decode_entities("a &amp; b"), "a & b");
        assert_eq!(decode_entities("&lt;script&gt;"), "<script>");
        // &amp;lt; 是「字面量 &lt;」：单次解码，不得变成 <
        assert_eq!(decode_entities("&amp;lt;"), "&lt;");
        // 混合顺序
        assert_eq!(decode_entities("&quot;&amp;&apos;"), "\"&'");
        // 无实体原样返回
        assert_eq!(decode_entities("plain"), "plain");
    }

    #[test]
    fn title_extraction_prefers_utf8_lossy() {
        // 提取器对二进制安全（from_utf8_lossy 输入不 panic）
        let t = extract_title("noise <title>caf\u{e9}</title> tail");
        assert_eq!(t, "café");
        assert_eq!(extract_title("no title here"), "");
    }
}
