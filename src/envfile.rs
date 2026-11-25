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
    std::fs::write(&path, out)
}
