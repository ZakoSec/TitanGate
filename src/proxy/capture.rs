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
    request_truncated: bool,
    response_truncated: bool,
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
    save_bytes_record(
        p,
        id,
        state,
        method,
        url,
        status,
        elapsed,
        error,
        request.into_bytes(),
        response.into_bytes(),
        false,
        truncated,
        wrapped,
    )
    .await;
}

pub(super) async fn save_bytes_record(
    p: &Proxy,
    id: &str,
    state: &str,
    method: &str,
    url: &str,
    status: u16,
    elapsed: u128,
    error: &str,
    request: Vec<u8>,
    response: Vec<u8>,
    request_truncated: bool,
    response_truncated: bool,
    wrapped: bool,
) {
    let truncated = request_truncated || response_truncated;
    let (title, search_head, search_body) = if state == "completed" {
        derive_meta(
            &String::from_utf8_lossy(&request),
            &String::from_utf8_lossy(&response),
        )
    } else {
        (String::new(), String::new(), String::new())
    };
    queue_capture(
        &p.app,
        PendingRecord {
            id: id.to_string(),
            project: p.project.clone(),
            state: state.to_string(),
            method: method.to_string(),
            url: url.to_string(),
            status,
            elapsed,
            error: error.to_string(),
            request,
            response,
            truncated,
            request_truncated,
            response_truncated,
            wrapped,
            title: title.clone(),
            search_head,
            search_body,
            search_url: url.to_lowercase(),
            search_title: title.to_lowercase(),
        },
    )
    .await;
}

// —— 批量落库队列：内存有界队列 + 后台刷写 —— //
// 高并发下每请求两个大事务会顶满 SQLite 单写锁：攒批后单事务写 N 条，
// 既削峰又保证 flows+bodies 成对原子。队列满时丢最旧（保新弃旧，代理转发不受影响）。
const QUEUE_MAX: usize = 8192;
const QUEUE_BYTES_MAX: usize = 64 * 1024 * 1024;
const BATCH_MAX: usize = 128;
const BATCH_BYTES_MAX: usize = 8 * 1024 * 1024;
const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);
const RETAIN_PER_PROJECT: i64 = 20_000;

#[derive(Default)]
pub(crate) struct CaptureQueue {
    records: VecDeque<PendingRecord>,
    bytes: usize,
    dropped: u64,
    write_failures: u64,
}
impl PendingRecord {
    fn bytes(&self) -> usize {
        self.request.len()
            + self.response.len()
            + self.search_head.len()
            + self.search_body.len()
            + self.search_url.len()
            + self.search_title.len()
            + self.id.len()
            + self.project.len()
            + self.url.len()
            + self.method.len()
            + self.state.len()
            + self.error.len()
            + self.title.len()
    }
}
impl CaptureQueue {
    fn push(&mut self, rec: PendingRecord) {
        self.push_with_budget(rec, QUEUE_MAX, QUEUE_BYTES_MAX);
    }
    fn push_with_budget(&mut self, rec: PendingRecord, max_records: usize, max_bytes: usize) {
        let size = rec.bytes();
        if size > max_bytes {
            self.dropped += 1;
            return;
        }
        while self.records.len() >= max_records || self.bytes + size > max_bytes {
            if let Some(old) = self.records.pop_front() {
                self.bytes -= old.bytes();
                self.dropped += 1;
            } else {
                break;
            }
        }
        self.bytes += size;
        self.records.push_back(rec);
    }
}
async fn queue_capture(app: &App, rec: PendingRecord) {
    // Producers hold the same run lock as stop/delete/switch, so no old connection
    // can enqueue after its project has been stopped.
    let runs = app.runs.lock().await;
    if runs.contains_key(&rec.project) {
        app.capture.lock().await.push(rec);
    }
}
pub(crate) async fn metrics(app: &App) -> Value {
    let q = app.capture.lock().await;
    json!({"pending":q.records.len(),"pending_bytes":q.bytes,
        "dropped":q.dropped,"write_failures":q.write_failures})
}
pub(crate) async fn flusher(app: std::sync::Weak<App>) {
    let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let Some(app) = app.upgrade() else {
            return;
        };
        if let Err(e) = flush(&app).await {
            eprintln!("capture flush failed: {e:#}");
        }
    }
}
// Serialize background and lifecycle flushes; failed batches return to the front of the queue.
// The queue retains its byte budget even on retry, and preserves update ordering by flow ID.
pub(crate) async fn flush(app: &App) -> Result<()> {
    let _flush = app.capture_flush.lock().await;
    let mut remaining = app.capture.lock().await.records.len();
    while remaining > 0 {
        let batch = {
            let mut q = app.capture.lock().await;
            let mut batch = Vec::new();
            let mut bytes = 0;
            while let Some(rec) = q.records.front() {
                if batch.len() >= remaining {
                    break;
                }
                if !batch.is_empty()
                    && (batch.len() >= BATCH_MAX || bytes + rec.bytes() > BATCH_BYTES_MAX)
                {
                    break;
                }
                let rec = q.records.pop_front().unwrap();
                bytes += rec.bytes();
                q.bytes -= rec.bytes();
                batch.push(rec);
            }
            batch
        };
        if batch.is_empty() {
            return Ok(());
        }
        remaining = remaining.saturating_sub(batch.len());
        if let Err(e) = write_batch(app, &batch).await {
            let mut q = app.capture.lock().await;
            q.write_failures += 1;
            // Keep the oldest updates first; shed newest queued records if retry would exceed budget.
            for rec in batch.into_iter().rev() {
                let size = rec.bytes();
                while q.records.len() >= QUEUE_MAX || q.bytes + size > QUEUE_BYTES_MAX {
                    if let Some(newest) = q.records.pop_back() {
                        q.bytes -= newest.bytes();
                        q.dropped += 1;
                    } else {
                        break;
                    }
                }
                q.bytes += size;
                q.records.push_front(rec);
            }
            return Err(e);
        }
    }
    Ok(())
}

// 单事务写一批：bodies/flows 成对；随后对涉及项目做保留淘汰（另一事务）。
async fn write_batch(app: &App, batch: &[PendingRecord]) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let mut stmts: Vec<(String, Vec<Val>)> = Vec::with_capacity(batch.len() * 2);
    for r in batch {
        stmts.push((
            "INSERT INTO bodies(flow_id,request,response,replay_of) VALUES(?,?,?,'') ON CONFLICT(flow_id) DO UPDATE SET request=excluded.request,response=excluded.response".into(),
            vec![Val::s(&r.id), Val::B(r.request.clone()), Val::B(r.response.clone())],
        ));
        stmts.push((
            "INSERT INTO flows(id,project,created_at,method,url,status,duration_ms,error,truncated,state,wrapped,title,search_head,search_body,search_url,search_title,request_truncated,response_truncated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,duration_ms=excluded.duration_ms,error=excluded.error,truncated=excluded.truncated,state=excluded.state,wrapped=excluded.wrapped,title=excluded.title,search_head=excluded.search_head,search_body=excluded.search_body,search_url=excluded.search_url,search_title=excluded.search_title,request_truncated=excluded.request_truncated,response_truncated=excluded.response_truncated".into(),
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
                Val::i(r.request_truncated as i64),
                Val::i(r.response_truncated as i64),
            ],
        ));
    }
    let db = app.db.read().await;
    db.with_tx(&stmts).await?;
    // Publish only committed records, so consumers can immediately fetch them.
    for r in batch {
        let _ = app.hub.send((
            r.project.clone(),
            json!({"id":r.id,"created_at":now(),
            "method":r.method,"url":r.url,"status":r.status,"duration_ms":r.elapsed as i64,
            "error":r.error,"truncated":r.truncated,"state":r.state}),
        ));
    }
    let projects: std::collections::HashSet<&str> =
        batch.iter().map(|r| r.project.as_str()).collect();
    for project in projects {
        if let Err(e) = prune_project(&db, project, RETAIN_PER_PROJECT).await {
            eprintln!("retention prune failed for {project}: {e:#}");
        }
    }
    Ok(())
}

// 按项目保留策略淘汰：flows 超 RETAIN_PER_PROJECT 时删最旧行，bodies 随行同事务。
async fn prune_project(db: &Db, project: &str, retain: i64) -> Result<()> {
    // Bound each cleanup transaction. Both dialects accept a positive LIMIT.
    let excess: Vec<(String,)> = db.fetch_all(
        "SELECT id FROM flows WHERE project=? ORDER BY created_at DESC,id DESC LIMIT 512 OFFSET ?",
        &[Val::s(project), Val::i(retain)],
    ).await?;
    let mut stmts = Vec::with_capacity(excess.len() * 2);
    for (id,) in excess {
        stmts.push(("DELETE FROM bodies WHERE flow_id=?", vec![Val::s(&id)]));
        stmts.push(("DELETE FROM flows WHERE id=?", vec![Val::s(&id)]));
    }
    if !stmts.is_empty() {
        db.with_tx(&stmts).await?;
    }
    Ok(())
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

    fn record(id: &str) -> PendingRecord {
        PendingRecord {
            id: id.into(),
            project: "project".into(),
            state: "completed".into(),
            method: "GET".into(),
            url: "http://fixture/".into(),
            status: 200,
            elapsed: 1,
            error: String::new(),
            request: vec![0xff],
            response: vec![0x80],
            truncated: false,
            request_truncated: false,
            response_truncated: false,
            wrapped: false,
            title: String::new(),
            search_head: String::new(),
            search_body: String::new(),
            search_url: String::new(),
            search_title: String::new(),
        }
    }
    #[test]
    fn queue_enforces_bytes_and_record_limits() {
        let mut q = CaptureQueue::default();
        let bytes = record("a").bytes();
        for id in ["a", "b", "c"] {
            q.push_with_budget(record(id), 10, bytes * 2);
        }
        assert_eq!(q.records.len(), 2);
        assert_eq!(q.records[0].id, "b");
        assert_eq!(q.bytes, bytes * 2);
        assert_eq!(q.dropped, 1);
        q.push_with_budget(record("d"), 1, bytes * 2);
        assert_eq!(q.records.len(), 1);
        assert_eq!(q.bytes, bytes);
        assert_eq!(q.dropped, 3);
        q.push_with_budget(record("oversized"), 1, 1);
        assert_eq!(q.records[0].id, "d");
        assert_eq!(q.dropped, 4);
    }

    #[tokio::test]
    async fn failed_batch_retries_atomically_then_notifies_and_prunes() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("titangate-unit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        let (db, backend) = store::connect("", &dir).await.unwrap();
        store::migrate(&db, backend).await.unwrap();
        let app = App {
            db: RwLock::new(db),
            lifecycle: Mutex::new(()),
            capture: Mutex::new(Default::default()),
            capture_flush: Mutex::new(()),
            db_target: std::sync::Mutex::new(String::new()),
            database_locked: false,
            dir: dir.clone(),
            key: [0; 32],
            jwt_key: [0; 32],
            host: "127.0.0.1".into(),
            bind: "127.0.0.1".into(),
            runs: Mutex::new(HashMap::new()),
            client: reqwest::Client::new(),
            mitm: crate::mitm::load_or_create(&dir).unwrap(),
            admin_port: 0,
            hub: tokio::sync::broadcast::channel(16).0,
        };
        let mut events = app.hub.subscribe();
        app.db
            .read()
            .await
            .execute("DROP TABLE bodies", &[])
            .await
            .unwrap();
        app.capture.lock().await.push(record("a"));
        assert!(flush(&app).await.is_err());
        assert!(
            events.try_recv().is_err(),
            "failed writes must not be published"
        );
        assert_eq!(app.capture.lock().await.write_failures, 1);
        assert_eq!(app.capture.lock().await.records[0].id, "a");
        app.db.read().await.execute("CREATE TABLE bodies(flow_id TEXT PRIMARY KEY,request BLOB NOT NULL,response BLOB NOT NULL,replay_of TEXT NOT NULL DEFAULT '')", &[]).await.unwrap();
        for id in ["b", "c", "d", "e"] {
            app.capture.lock().await.push(record(id));
        }
        flush(&app).await.unwrap();
        assert_eq!(app.capture.lock().await.bytes, 0);
        let (_, event) = events.try_recv().unwrap();
        let db = app.db.read().await;
        let body = db
            .read_body(event["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body.request, vec![0xff]);
        assert_eq!(body.response, vec![0x80]);
        drop(db);
        let mut wrapper = record("a");
        wrapper.wrapped = true;
        app.capture.lock().await.push(wrapper);
        flush(&app).await.unwrap();
        let db = app.db.read().await;
        let wrapped: (i64,) = db
            .fetch_one("SELECT wrapped FROM flows WHERE id='a'", &[])
            .await
            .unwrap();
        assert_eq!(
            wrapped.0, 1,
            "protocol detection must hide an existing connection wrapper"
        );
        prune_project(&db, "project", 2).await.unwrap();
        let flows: (i64,) = db
            .fetch_one("SELECT COUNT(*) FROM flows", &[])
            .await
            .unwrap();
        let bodies: (i64,) = db
            .fetch_one("SELECT COUNT(*) FROM bodies", &[])
            .await
            .unwrap();
        assert_eq!((flows.0, bodies.0), (2, 2));
        db.close().await;
        drop(db);
        drop(app);
        std::fs::remove_dir_all(dir).unwrap();
    }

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
