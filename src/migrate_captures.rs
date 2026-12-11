// 历史 captures/*.json 导入 bodies 表：单库化迁移。
// 启动时后台执行：逐文件解析 {request,response,replay_of} 入库后删除源文件；
// 已有 bodies 行（flow_id 冲突）跳过写入但仍删除文件（行内即最新内容）。
// 单文件失败仅告警不阻塞——旧文件保留，下次启动重试。
use crate::*;

pub(crate) async fn run(app: &App) {
    let dir = app.dir.join("captures");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return; // 目录不存在：全新实例
    };
    // 收 .json（导入）与 .tmp（旧版本写一半的残留，直接删）。
    let mut files: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .map(|x| x == "json" || x == "tmp")
                .unwrap_or(false)
        })
        .collect();
    files.retain(|p| {
        if p.extension().map(|x| x == "tmp").unwrap_or(false) {
            let _ = std::fs::remove_file(p);
            false
        } else {
            true
        }
    });
    if files.is_empty() {
        let _ = tokio::fs::remove_dir(&dir).await;
        return;
    }
    eprintln!("发现 {} 个历史抓包文件，正在导入数据库…", files.len());
    let mut imported = 0usize;
    let mut failed = 0usize;
    for path in files {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        match import_one(app, &stem, &path).await {
            Ok(true) => {
                let _ = tokio::fs::remove_file(&path).await;
                imported += 1;
            }
            Ok(false) => {
                // bodies 已有该行，或 flows 行已不存在（孤儿文件）：文件即冗余，删。
                let _ = tokio::fs::remove_file(&path).await;
                imported += 1;
            }
            Err(_) => failed += 1,
        }
    }
    if failed > 0 {
        eprintln!("抓包文件导入完成：{imported} 成功，{failed} 失败（失败文件保留，下次启动重试）");
    } else {
        eprintln!("抓包文件已全部导入数据库（{imported} 条），captures 目录已清空");
        // 目录空了顺手删掉，避免再被扫描。
        let _ = tokio::fs::remove_dir(&dir).await;
    }
}

// Ok(true)=新写入；Ok(false)=行已存在或源数据无对应 flows 行（孤儿）。
async fn import_one(app: &App, flow_id: &str, path: &std::path::Path) -> Result<bool> {
    // 孤儿判定：flows 行已不存在（历史删库/删项目遗留的文件）——正文无处挂靠，
    // 直接删除文件，不导入，避免 bodies 憋出无检索意义的死数据。
    let flow_exists: Option<(String,)> = app
        .db
        .read()
        .await
        .fetch_optional("SELECT id FROM flows WHERE id=?", &[Val::s(flow_id)])
        .await?;
    if flow_exists.is_none() {
        return Ok(false);
    }
    if app.db.read().await.read_body(flow_id).await?.is_some() {
        return Ok(false);
    }
    let raw = tokio::fs::read(path).await?;
    let v: Value = serde_json::from_slice(&raw)?;
    let request = v
        .get("request")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    let response = v
        .get("response")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec();
    let replay_of = v
        .get("replay_of")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    app.db
        .read()
        .await
        .upsert_body(flow_id, &request, &response, &replay_of)
        .await?;
    Ok(true)
}
