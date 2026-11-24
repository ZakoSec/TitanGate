use super::*;
use axum::extract::Query;
use sqlx::{QueryBuilder, Sqlite};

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
fn where_clause<'a>(b: &mut QueryBuilder<'a, Sqlite>, id: &'a str, f: &'a Filter, snapshot: i64) {
    b.push(" WHERE wrapped=0 AND project=")
        .push_bind(id)
        .push(" AND rowid<=")
        .push_bind(snapshot);
    if !f.q.trim().is_empty() {
        b.push(" AND (instr(lower(url),lower(")
            .push_bind(f.q.trim())
            .push("))>0 OR instr(lower(error),lower(")
            .push_bind(f.q.trim())
            .push("))>0)");
    }
    if !f.method.is_empty() {
        b.push(" AND method=").push_bind(&f.method);
    }
    if !f.state.is_empty() {
        b.push(" AND state=").push_bind(&f.state);
    }
    if let Ok(status) = f.status.parse::<i64>() {
        b.push(" AND status=").push_bind(status);
    } else if let Some(class) = f
        .status
        .strip_suffix("xx")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| (1..=5).contains(n))
    {
        b.push(" AND status>=")
            .push_bind(class * 100)
            .push(" AND status<")
            .push_bind((class + 1) * 100);
    }
    if let Some(t) = f.from {
        b.push(" AND created_at>=").push_bind(t);
    }
    if let Some(t) = f.to {
        b.push(" AND created_at<=").push_bind(t);
    }
}
pub(super) async fn history(
    State(a): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    Query(f): Query<Filter>,
) -> ApiResult {
    owned(&a, &h, &id).await?;
    if f.q.len() > 500 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "搜索条件过长".into()));
    }
    let page = f.page.unwrap_or(1).clamp(1, 1_000_000);
    let limit = f.limit.unwrap_or(50).clamp(1, 200);
    let max: (i64,) = sqlx::query_as("SELECT COALESCE(MAX(rowid),0) FROM flows WHERE project=?")
        .bind(&id)
        .fetch_one(&a.db)
        .await?;
    let snapshot = f.snapshot.unwrap_or(max.0).min(max.0).max(0);
    let mut count = QueryBuilder::new("SELECT COUNT(*) FROM flows");
    where_clause(&mut count, &id, &f, snapshot);
    let total: (i64,) = count.build_query_as().fetch_one(&a.db).await?;
    let mut query = QueryBuilder::new("SELECT * FROM flows");
    where_clause(&mut query, &id, &f, snapshot);
    query
        .push(" ORDER BY created_at DESC,rowid DESC LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind((page - 1) * limit);
    let rows = query.build().fetch_all(&a.db).await?;
    let stats=sqlx::query("SELECT COUNT(*) AS total,COALESCE(SUM(state IN ('connecting','active')),0) AS active,COALESCE(SUM(error<>'' OR status>=400),0) AS errors FROM flows WHERE project=? AND wrapped=0").bind(&id).fetch_one(&a.db).await?;
    Ok(Json(
        json!({"items":rows.iter().map(flow_json).collect::<Vec<_>>(),"total":total.0,"page":page,"limit":limit,"snapshot":snapshot,"stats":{"total":stats.get::<i64,_>("total"),"active":stats.get::<i64,_>("active"),"errors":stats.get::<i64,_>("errors")}}),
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
    owned(&a, &h, &id).await?;
    let source_row =
        sqlx::query("SELECT method,state,truncated FROM flows WHERE project=? AND id=?")
            .bind(&id)
            .bind(&source)
            .fetch_optional(&a.db)
            .await?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "流量不存在".into()))?;
    let method: String = source_row.get("method");
    if matches!(method.as_str(), "CONNECT" | "SOCKS5")
        || source_row.get::<String, _>("state") != "completed"
        || source_row.get::<i64, _>("truncated") != 0
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "仅支持重放已完成且完整保存的 HTTP 请求，隧道记录无法重放".into(),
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
                format!("HTTP {status}\n{h}\n\n{}", String::from_utf8_lossy(&bytes)),
                error,
                truncated,
            )
        }
        Err(e) => (502, String::new(), e.to_string(), false),
    };
    let request = format!(
        "{} {} HTTP/1.1\n{}\n\n{}",
        verb,
        url,
        proxy::safe_headers(&headers),
        body
    );
    let flow = uuid::Uuid::new_v4().to_string();
    let path = a.dir.join("captures").join(format!("{flow}.json"));
    tokio::fs::write(
        path,
        serde_json::to_vec(&json!({"request":request,"response":response,"replay_of":source}))
            .map_err(anyhow::Error::from)?,
    )
    .await
    .map_err(anyhow::Error::from)?;
    sqlx::query("INSERT INTO flows(id,project,created_at,method,url,status,duration_ms,error,truncated,state) VALUES(?,?,?,?,?,?,?,?,?,'completed')").bind(&flow).bind(&id).bind(now()).bind(verb.as_str()).bind(url.as_str()).bind(status as i64).bind(began.elapsed().as_millis() as i64).bind(&error).bind(truncated as i64).execute(&a.db).await?;
    let _ = a.hub.send((
        id.clone(),
        json!({"id":flow,"created_at":now(),"method":verb.as_str(),"url":url.as_str(),"status":status,"duration_ms":began.elapsed().as_millis() as i64,"error":error,"truncated":truncated,"state":"completed"}),
    ));
    Ok(Json(
        json!({"id":flow,"method":verb.as_str(),"url":url.as_str(),"status":status,"duration_ms":began.elapsed().as_millis(),"error":error,"request":request,"response":response,"truncated":truncated,"replay_of":source}),
    ))
}
