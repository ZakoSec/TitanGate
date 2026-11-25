// 数据目录内 .env 的轻量读写：提供默认管理员账号与当前数据库选择。
// 格式为 KEY=VALUE 行，支持 # 注释与成对引号包裹的值；不引入额外依赖。
use std::collections::HashMap;
use std::path::Path;

fn env_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join(".env")
}

pub(crate) fn load(data_dir: &Path) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(text) = std::fs::read_to_string(env_path(data_dir)) else {
        return out;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let mut v = v.trim();
        if v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"'))
                || (v.starts_with('\'') && v.ends_with('\'')))
        {
            v = &v[1..v.len() - 1];
        }
        out.insert(k.trim().to_string(), v.to_string());
    }
    out
}

// 更新单个键并保留其余行；文件不存在时创建。
pub(crate) fn set(data_dir: &Path, key: &str, value: &str) -> Result<(), std::io::Error> {
    let path = env_path(data_dir);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut found = false;
    for line in lines.iter_mut() {
        let hit = line
            .split_once('=')
            .map(|(k, _)| k.trim() == key)
            .unwrap_or(false);
        if hit {
            *line = format!("{key}={value}");
            found = true;
        }
    }
    if !found {
        lines.push(format!("{key}={value}"));
    }
    let mut out = String::new();
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
    // .env 含管理员密码与数据库凭据：始终以 0600 写入。
    write_private(&path, out.as_bytes())
}
fn write_private(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 已存在的文件 mode 不受 OpenOptions 影响，显式收紧。
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 旧版本把初始管理员凭据写在 bootstrap/admin.txt。启动时迁移到 .env 并移除旧文件，
/// 避免升级后用户找不到密码；.env 已有密码时仅清理旧文件。
pub(crate) fn migrate_legacy(dir: &Path) {
    let legacy = dir.join("bootstrap/admin.txt");
    if !legacy.exists() {
        return;
    }
    if admin_password(dir).is_some() {
        let _ = std::fs::remove_file(&legacy);
        let _ = std::fs::remove_dir(dir.join("bootstrap"));
        return;
    }
    let Ok(text) = std::fs::read_to_string(&legacy) else {
        return;
    };
    let mut user = None;
    let mut pass = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("username: ") {
            user = Some(v.trim().to_string());
        }
        if let Some(v) = line.strip_prefix("password: ") {
            pass = Some(v.trim().to_string());
        }
    }
    if let (Some(user), Some(pass)) = (user, pass) {
        if set(dir, "ADMIN_USERNAME", &user).is_ok() && set(dir, "ADMIN_PASSWORD", &pass).is_ok() {
            let _ = std::fs::remove_file(&legacy);
            let _ = std::fs::remove_dir(dir.join("bootstrap"));
            println!("已将初始管理员凭据从 bootstrap/admin.txt 迁移到 .env");
        }
    }
}

/// 收紧既有 .env 权限为 0600（文件不存在则忽略）。
pub(crate) fn secure(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir.join(".env"), std::fs::Permissions::from_mode(0o600));
    }
}
/// 管理员密码配置值：仅当 .env 存在 ADMIN_PASSWORD 且非空时返回 Some。
/// 空值（如照模板漏填）视为未配置，避免生成「空密码管理员」。
pub(crate) fn admin_password(dir: &Path) -> Option<String> {
    load(dir)
        .get("ADMIN_PASSWORD")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}
/// 确保 .env 中存在管理员凭据；缺失（或为空）时生成并持久化。
/// 返回 (用户名, 密码, 是否本次生成)。
pub(crate) fn ensure_admin(dir: &Path) -> Result<(String, String, bool), std::io::Error> {
    let env = load(dir);
    let username = env
        .get("ADMIN_USERNAME")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "admin".into());
    if let Some(password) = admin_password(dir) {
        return Ok((username, password, false));
    }
    let password = crate::secret();
    set(dir, "ADMIN_USERNAME", &username)?;
    set(dir, "ADMIN_PASSWORD", &password)?;
    Ok((username, password, true))
}
