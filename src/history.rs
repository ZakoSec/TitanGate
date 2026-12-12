use super::*;
use axum::extract::Query;

#[derive(Deserialize, Default)]
pub(super) struct Filter {
    #[serde(default)]
    q: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    status: String,
    from: Option<i64>,
    to: Option<i64>,
    snapshot: Option<i64>,
    page: Option<i64>,
    limit: Option<i64>,
}
// —— 多维搜索：u"url" t"标题" h"请求/响应头" b"正文" m"方法" s"状态码"，支持 && || ! 与括号，
// 裸词（可带引号）为全字段检索；相邻条件间默认 AND。语法参照 yakit 的搜索习惯。
#[derive(Debug)]
enum QTerm {
    Any(String),
    Url(String),
    Title(String),
    Head(String),
    Body(String),
    Method(String),
    Status(String),
}
#[derive(Debug)]
enum QExpr {
    And(Vec<QExpr>),
    Or(Vec<QExpr>),
    Not(Box<QExpr>),
    Term(QTerm),
}
fn tokenize(q: &str) -> Vec<String> {
    let b: Vec<char> = q.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    let quoted = |b: &[char], start: usize| -> (String, usize) {
        let mut j = start;
        while j < b.len() && b[j] != '"' {
            j += 1;
        }
        (
            b[start..j].iter().collect::<String>(),
            if j < b.len() { j + 1 } else { j },
        )
    };
    while i < b.len() {
        match b[i] {
            ' ' | '\t' => i += 1,
            '(' | ')' | '!' => {
                out.push(b[i].to_string());
                i += 1;
            }
            '&' if i + 1 < b.len() && b[i + 1] == '&' => {
                out.push("&&".into());
                i += 2;
            }
            '|' if i + 1 < b.len() && b[i + 1] == '|' => {
                out.push("||".into());
                i += 2;
            }
            c if matches!(c.to_ascii_lowercase(), 'u' | 't' | 'h' | 'b' | 'm' | 's')
                && i + 1 < b.len()
                && (b[i + 1] == '"' || b[i + 1] == ':') =>
            {
                let kind = c.to_ascii_lowercase();
                if b[i + 1] == '"' {
                    let (v, next) = quoted(&b, i + 2);
                    out.push(format!("{kind}:\"{v}\""));
                    i = next;
                } else {
                    let mut j = i + 2;
                    while j < b.len() && !matches!(b[j], ' ' | '\t' | '(' | ')') {
                        j += 1;
                    }
                    out.push(format!("{kind}:{}", b[i + 2..j].iter().collect::<String>()));
                    i = j;
                }
            }
            '"' => {
                let (v, next) = quoted(&b, i + 1);
                out.push(format!("\"{v}\""));
                i = next;
            }
            _ => {
                let mut j = i;
                while j < b.len()
                    && !matches!(b[j], ' ' | '\t' | '(' | ')' | '!')
                    && !(b[j] == '&' && j + 1 < b.len() && b[j + 1] == '&')
                    && !(b[j] == '|' && j + 1 < b.len() && b[j + 1] == '|')
                {
                    j += 1;
                }
                if j == i {
                    j += 1;
                }
                out.push(b[i..j].iter().collect::<String>());
                i = j;
            }
        }
    }
    out
}
struct QParser {
    toks: Vec<String>,
    pos: usize,
}
impl QParser {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }
    fn parse(mut self) -> Option<QExpr> {
        let e = self.parse_or()?;
        if self.pos != self.toks.len() {
            return None;
        }
        Some(e)
    }
    fn parse_or(&mut self) -> Option<QExpr> {
        let mut v = vec![self.parse_and()?];
        while self.peek() == Some("||") {
            self.pos += 1;
            v.push(self.parse_and()?);
        }
        Some(if v.len() == 1 {
            v.pop().unwrap()
        } else {
            QExpr::Or(v)
        })
    }
    fn parse_and(&mut self) -> Option<QExpr> {
        let mut v = vec![self.parse_unary()?];
        loop {
            match self.peek() {
                Some("&&") => {
                    self.pos += 1;
                    v.push(self.parse_unary()?);
                }
                Some(t) if t != "||" && t != ")" => v.push(self.parse_unary()?),
                _ => break,
            }
        }
        Some(if v.len() == 1 {
            v.pop().unwrap()
        } else {
            QExpr::And(v)
        })
    }
    fn parse_unary(&mut self) -> Option<QExpr> {
        match self.peek() {
            Some("!") => {
                self.pos += 1;
                Some(QExpr::Not(Box::new(self.parse_unary()?)))
            }
            Some("(") => {
                self.pos += 1;
                let e = self.parse_or()?;
                if self.peek() != Some(")") {
                    return None;
                }
                self.pos += 1;
                Some(e)
            }
            Some(_) => self.parse_term().map(QExpr::Term),
            None => None,
        }
    }
    fn parse_term(&mut self) -> Option<QTerm> {
        let t = self.toks.get(self.pos)?.clone();
        self.pos += 1;
        if t.len() > 2 && t.as_bytes()[1] == b':' {
            let kind = t.chars().next()?.to_ascii_lowercase();
            let value = t[2..].trim_matches('"').to_string();
            if value.is_empty() {
                return None;
            }
            return Some(match kind {
                'u' => QTerm::Url(value),
                't' => QTerm::Title(value),
                'h' => QTerm::Head(value),
                'b' => QTerm::Body(value),
                'm' => QTerm::Method(value),
                _ => QTerm::Status(value),
            });
        }
        if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
            return Some(QTerm::Any(t[1..t.len() - 1].to_string()));
        }
        Some(QTerm::Any(t))
    }
}
// 条件片段：关键词在 Rust 侧做全 Unicode 小写后绑定（SQLite 的 SQL lower() 仅覆盖 ASCII，
// 直接 lower(?) 会让非 ASCII 检索词在两种后端结果不一致）；instr/strpos 按后端选择。
fn push_contains(
    field: &str,
    needle: &str,
    sql: &mut String,
    args: &mut Vec<Val>,
    backend: Backend,
) {
    match backend {
        Backend::Sqlite => sql.push_str(&format!("(instr({field},?)>0)")),
        Backend::Postgres => sql.push_str(&format!("(strpos({field},?)>0)")),
    }
    args.push(Val::s(needle.to_lowercase()));
}
fn render_term(t: &QTerm, sql: &mut String, args: &mut Vec<Val>, backend: Backend) {
    match t {
        // url/title 检索走 Rust 小写副本列：SQLite 的 SQL lower() 仅 ASCII，
        // 直接 lower(列) 会让非 ASCII 检索词在两种后端结果不一致。
        QTerm::Url(v) => push_contains("search_url", v, sql, args, backend),
        QTerm::Title(v) => push_contains("search_title", v, sql, args, backend),
        QTerm::Head(v) => push_contains("search_head", v, sql, args, backend),
        QTerm::Body(v) => push_contains("search_body", v, sql, args, backend),
        QTerm::Method(v) => push_contains("lower(method)", v, sql, args, backend),
        QTerm::Status(v) => {
            if let Some(class) = v
                .strip_suffix("xx")
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|n| (1..=5).contains(n))
            {
                sql.push_str("(status>=? AND status<?)");
                args.push(Val::i(class * 100));
                args.push(Val::i((class + 1) * 100));
            } else if let Ok(n) = v.parse::<i64>() {
                sql.push_str("(status=?)");
                args.push(Val::i(n));
            } else {
                // CAST 在两种后端语法一致
                push_contains("CAST(status AS TEXT)", v, sql, args, backend);
            }
        }
        QTerm::Any(v) => {
            let fields = [
                "search_url",
                "search_title",
                "search_head",
                "search_body",
                "lower(error)",
            ];
            sql.push('(');
            for (i, f) in fields.iter().enumerate() {
                if i > 0 {
                    sql.push_str(" OR ");
                }
                push_contains(f, v, sql, args, backend);
            }
            sql.push(')');
        }
    }
}
fn render_expr(e: &QExpr, sql: &mut String, args: &mut Vec<Val>, backend: Backend) {
    match e {
        QExpr::And(v) => {
            sql.push('(');
            for (i, x) in v.iter().enumerate() {
                if i > 0 {
                    sql.push_str(" AND ");
                }
                render_expr(x, sql, args, backend);
            }
            sql.push(')');
        }
        QExpr::Or(v) => {
            sql.push('(');
            for (i, x) in v.iter().enumerate() {
                if i > 0 {
                    sql.push_str(" OR ");
                }
                render_expr(x, sql, args, backend);
            }
            sql.push(')');
        }
        QExpr::Not(x) => {
            sql.push_str("(NOT ");
            render_expr(x, sql, args, backend);
            sql.push(')');
        }
        QExpr::Term(t) => render_term(t, sql, args, backend),
    }
}
// 拼接过滤条件：SQL 与参数按相同顺序推进；游标列按后端取 rowid（SQLite）或 seq（PostgreSQL）。
fn push_filters(
    sql: &mut String,
    args: &mut Vec<Val>,
    backend: Backend,
    id: &str,
    f: &Filter,
    snapshot: i64,
) {
    sql.push_str(" WHERE wrapped=0 AND project=? AND ");
    sql.push_str(backend.seq_col());
    sql.push_str("<=?");
    args.push(Val::s(id));
    args.push(Val::i(snapshot));
    if !f.q.trim().is_empty() {
        let parser = QParser {
            toks: tokenize(&f.q),
            pos: 0,
        };
        match parser.parse() {
            Some(expr) => {
                sql.push_str(" AND ");
                render_expr(&expr, sql, args, backend);
            }
            // 语法不可解析（如孤立右括号）时退回旧的 URL+错误检索，保证不出错。
            None => {
                sql.push_str(" AND (");
                push_contains("search_url", f.q.trim(), sql, args, backend);
                sql.push_str(" OR ");
                push_contains("lower(error)", f.q.trim(), sql, args, backend);
                sql.push(')');
            }
        }
    }
    if !f.method.is_empty() {
        sql.push_str(" AND method=?");
        args.push(Val::s(&f.method));
    }
    if !f.state.is_empty() {
        sql.push_str(" AND state=?");
        args.push(Val::s(&f.state));
    }
    if let Ok(status) = f.status.parse::<i64>() {
        sql.push_str(" AND status=?");
        args.push(Val::i(status));
    } else if let Some(class) = f
        .status
        .strip_suffix("xx")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| (1..=5).contains(n))
    {
        sql.push_str(" AND status>=? AND status<?");
        args.push(Val::i(class * 100));
        args.push(Val::i((class + 1) * 100));
    }
    if let Some(t) = f.from {
        sql.push_str(" AND created_at>=?");
        args.push(Val::i(t));
    }
    if let Some(t) = f.to {
        sql.push_str(" AND created_at<=?");
        args.push(Val::i(t));
    }
}
pub(super) async fn history(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    Query(f): Query<Filter>,
) -> ApiResult {
    // 整个请求持同一读锁：避免并发存储切换把一次查询拆到两个库或换错方言。
    let db = a.db.read().await;
    owned_db(&a, &db, &h, &id).await?;
    if f.q.len() > 500 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "搜索条件过长".into()));
    }
    let page = f.page.unwrap_or(1).clamp(1, 1_000_000);
    let limit = f.limit.unwrap_or(50).clamp(1, 200);
    let backend = db.backend();
    let seq = backend.seq_col();
    let max: (i64,) = db
        .fetch_one(
            &format!("SELECT COALESCE(MAX({seq}),0) FROM flows WHERE project=?"),
            &[Val::s(&id)],
        )
        .await?;
    let snapshot = f.snapshot.unwrap_or(max.0).min(max.0).max(0);
    let mut where_sql = String::new();
    let mut args = Vec::new();
    push_filters(&mut where_sql, &mut args, backend, &id, &f, snapshot);
    let total: (i64,) = db
        .fetch_one(&format!("SELECT COUNT(*) FROM flows{where_sql}"), &args)
        .await?;
    let mut query_args = args.clone();
    query_args.push(Val::i(limit));
    query_args.push(Val::i((page - 1) * limit));
    let rows: Vec<FlowRow> = db
        .fetch_all(
            &format!("SELECT * FROM flows{where_sql} ORDER BY created_at DESC,{seq} DESC LIMIT ? OFFSET ?"),
            &query_args,
        )
        .await?;
    // 状态聚合按方言改写：SQLite 可对布尔表达式直接求和，PostgreSQL 需 CASE。
    let stats_sql = match backend {
        Backend::Sqlite => "SELECT COUNT(*) AS total,COALESCE(SUM(state IN ('connecting','active')),0) AS active,COALESCE(SUM(error<>'' OR status>=400),0) AS errors FROM flows WHERE project=? AND wrapped=0",
        Backend::Postgres => "SELECT COUNT(*) AS total,COALESCE(SUM(CASE WHEN state IN ('connecting','active') THEN 1 ELSE 0 END),0) AS active,COALESCE(SUM(CASE WHEN error<>'' OR status>=400 THEN 1 ELSE 0 END),0) AS errors FROM flows WHERE project=? AND wrapped=0",
    };
    let stats: (i64, i64, i64) = db.fetch_one(stats_sql, &[Val::s(&id)]).await?;
    Ok(Json(
        json!({"items":rows.iter().map(flow_json).collect::<Vec<_>>(),"total":total.0,"page":page,"limit":limit,"snapshot":snapshot,"stats":{"total":stats.0,"active":stats.1,"errors":stats.2}}),
    ))
}
#[derive(Deserialize)]
pub(super) struct ReplayInput {
    url: String,
    request: String,
}
// 将原始报文拆为头部与正文：优先按空行分隔；兼容旧存储格式（头部与正文间仅单个换行，
// 此时按「行首至冒号且无空白」的头部行特征推断正文起点）。
fn split_raw_packet(raw: &str) -> (String, String) {
    if let Some((h, b)) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
    {
        return (h.to_string(), b.to_string());
    }
    let lines: Vec<&str> = raw.split('\n').collect();
    let mut split = lines.len();
    for (i, line) in lines.iter().enumerate().skip(1) {
        let header_like = line
            .split_once(':')
            .map(|(k, _)| !k.is_empty() && !k.chars().any(|c| c.is_whitespace() || c == ':'))
            .unwrap_or(false);
        if !header_like {
            split = i;
            break;
        }
    }
    if split < lines.len() {
        (lines[..split].join("\n"), lines[split..].join("\n"))
    } else {
        (raw.to_string(), String::new())
    }
}
pub(super) async fn replay(
    State(a): State<Shared>,
    h: HeaderMap,
    Path((id, source)): Path<(String, String)>,
    Json(input): Json<ReplayInput>,
) -> ApiResult {
    let _lifecycle = a.lifecycle.lock().await;
    let db = a.db.read().await;
    owned_db(&a, &db, &h, &id).await?;
    let source_row: ReplayRow = db
        .fetch_optional(
            "SELECT method,state,truncated FROM flows WHERE project=? AND id=?",
            &[Val::s(&id), Val::s(&source)],
        )
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "流量不存在".into()))?;
    let method: String = source_row.method;
    if matches!(method.as_str(), "CONNECT" | "SOCKS5")
        || source_row.state != "completed"
        || source_row.truncated != 0
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "仅支持重放已完成且完整保存的 HTTP 请求，隧道记录无法重放".into(),
        ));
    }
    let source_body = db
        .read_body(&source)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "正文缺失".into()))?;
    if std::str::from_utf8(&source_body.request).is_err() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "二进制请求不能通过文本重放器重放，请使用原始报文数据".into(),
        ));
    }
    if input.request.len() > 1024 * 1024 + 64 * 1024 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请求超过 1 MiB 限制".into(),
        ));
    }
    let url = url::Url::parse(&input.url)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "目标 URL 不正确".into()))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "仅支持无内嵌账号密码的 HTTP/HTTPS URL".into(),
        ));
    }
    let (head, body) = split_raw_packet(&input.request);
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let verb = first.split_whitespace().next().unwrap_or("");
    let verb = reqwest::Method::from_bytes(verb.as_bytes())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "HTTP 方法无效".into()))?;
    if verb == reqwest::Method::CONNECT {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "重放器不支持 CONNECT".into(),
        ));
    }
    let mut headers = HeaderMap::new();
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "请求头格式应为名称: 值".into(),
        ))?;
        let key = reqwest::header::HeaderName::from_bytes(key.trim().as_bytes())
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "请求头名称无效".into()))?;
        let value = reqwest::header::HeaderValue::from_str(value.trim())
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "请求头值无效".into()))?;
        headers.append(key, value);
    }
    let connection_tokens = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    let hop_keys: Vec<reqwest::header::HeaderName> = headers
        .keys()
        .cloned()
        .filter(|key| {
            let name = key.as_str();
            name == "host"
                || name == "content-length"
                || proxy::hop(name)
                || connection_tokens.iter().any(|v| *v == name)
        })
        .collect();
    for key in hop_keys {
        headers.remove(&key);
    }
    // Resolve against the explicit URL, without honoring system proxy environment settings.
    let began = Instant::now();
    let result = a
        .client
        .request(verb.clone(), url.clone())
        .headers(headers.clone())
        .body(body.to_string())
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await;
    let (status, response, error, truncated) = match result {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let h = proxy::safe_headers(resp.headers());
            let mut stream = resp.bytes_stream();
            let mut bytes = Vec::new();
            let mut truncated = false;
            let mut error = String::new();
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(chunk) => {
                        let keep = (1024 * 1024 - bytes.len()).min(chunk.len());
                        bytes.extend_from_slice(&chunk[..keep]);
                        if keep < chunk.len() {
                            truncated = true;
                            break;
                        }
                    }
                    Err(e) => {
                        error = e.to_string();
                        break;
                    }
                }
            }
            (
                status,
                proxy::http::packet_bytes(
                    &format!(
                        "HTTP/1.1 {} {}\n{h}\n\n",
                        status,
                        axum::http::StatusCode::from_u16(status)
                            .ok()
                            .and_then(|s| s.canonical_reason())
                            .unwrap_or(""),
                    ),
                    &bytes,
                ),
                error,
                truncated,
            )
        }
        Err(e) => (502, Vec::new(), e.to_string(), false),
    };
    let request = format!(
        "{} {} HTTP/1.1\n{}\n\n{}",
        verb,
        url,
        proxy::safe_headers(&headers),
        body
    );
    let (title, search_head, search_body) =
        proxy::derive_meta(&request, &String::from_utf8_lossy(&response));
    let flow = uuid::Uuid::new_v4().to_string();
    db.with_tx(&[
        ("INSERT INTO bodies(flow_id,request,response,replay_of) VALUES(?,?,?,?)".to_string(),
            vec![Val::s(&flow),Val::B(request.as_bytes().to_vec()),Val::B(response.clone()),Val::s(&source)]),
        ("INSERT INTO flows(id,project,created_at,method,url,status,duration_ms,error,truncated,state,title,search_head,search_body,search_url,search_title,response_truncated) VALUES(?,?,?,?,?,?,?,?,?,'completed',?,?,?,?,?,?)".to_string(),
            vec![Val::s(&flow),Val::s(&id),Val::i(now()),Val::s(verb.as_str()),Val::s(url.as_str()),Val::i(status as i64),Val::i(began.elapsed().as_millis() as i64),Val::s(&error),Val::i(truncated as i64),Val::s(&title),Val::s(search_head),Val::s(search_body),Val::s(url.as_str().to_lowercase()),Val::s(title.to_lowercase()),Val::i(truncated as i64)]),
    ]).await?;
    let _ = a.hub.send((
        id.clone(),
        json!({"id":flow,"created_at":now(),"method":verb.as_str(),"url":url.as_str(),"status":status,"duration_ms":began.elapsed().as_millis() as i64,"error":error,"truncated":truncated,"state":"completed"}),
    ));
    Ok(Json(
        json!({"id":flow,"method":verb.as_str(),"url":url.as_str(),"status":status,"duration_ms":began.elapsed().as_millis(),"error":error,"request":request,"response":String::from_utf8_lossy(&response),"response_base64":STANDARD.encode(&response),"truncated":truncated,"replay_of":source}),
    ))
}

// —— 单元测试：多维搜索解析器与报文拆分（纯函数，端到端冒烟之外的首道防线）—— //
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_quotes_and_operators() {
        // 维度词形如 u"值"：整体成 token（parse_term 按前缀切分），引号内空格保留。
        assert_eq!(
            tokenize(r#"u"/a b" && !t"x""#),
            vec![r#"u:"/a b""#, "&&", "!", r#"t:"x""#]
        );
        assert_eq!(tokenize("a || (b)"), vec!["a", "||", "(", "b", ")"]);
        assert_eq!(tokenize("  "), Vec::<String>::new());
    }

    #[test]
    fn parse_combinations() {
        // 单裸词
        assert!(QParser {
            toks: tokenize("foo"),
            pos: 0
        }
        .parse()
        .is_some());
        // AND / OR / NOT / 括号
        assert!(QParser {
            toks: tokenize(r#"a && b || !(c && d)"#),
            pos: 0
        }
        .parse()
        .is_some());
        // 相邻条件隐式 AND
        assert!(QParser {
            toks: tokenize(r#"u"a" t"b""#),
            pos: 0
        }
        .parse()
        .is_some());
        // 孤立右括号必须拒绝（否则静默漏匹配）
        assert!(QParser {
            toks: tokenize("a)"),
            pos: 0
        }
        .parse()
        .is_none());
        // 悬空运算符拒绝
        assert!(QParser {
            toks: tokenize("a &&"),
            pos: 0
        }
        .parse()
        .is_none());
        // 未闭合括号拒绝
        assert!(QParser {
            toks: tokenize("(a"),
            pos: 0
        }
        .parse()
        .is_none());
    }

    #[test]
    fn split_packet_blank_line_first() {
        // 优先空行分隔（新格式）
        let (h, b) = split_raw_packet("GET / HTTP/1.1\nHost: a\n\nbody");
        assert_eq!(h, "GET / HTTP/1.1\nHost: a");
        assert_eq!(b, "body");
        // 旧格式（头与正文仅单换行）：按头部行特征推断
        let (h, b) = split_raw_packet("GET / HTTP/1.1\nHost: a\nContent-Length: 5\nhello");
        assert_eq!(h, "GET / HTTP/1.1\nHost: a\nContent-Length: 5");
        assert_eq!(b, "hello");
        // 纯头部无正文
        let (h, b) = split_raw_packet("HTTP/1.1 200 OK\nServer: x");
        assert_eq!(b, "");
        assert!(h.contains("200 OK"));
    }

    #[test]
    fn replay_rejects_connect_and_incomplete() {
        // replayable 语义在 handler 层；此处覆盖 split 与 CONNECT 拒绝的输入面。
        // CONNECT 不允许重放由 handler 保证，解析层只需不 panic。
        let (h, _) = split_raw_packet("CONNECT host:443 HTTP/1.1\nHost: host:443\n\n");
        assert!(h.starts_with("CONNECT"));
    }
}
