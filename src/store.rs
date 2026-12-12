// 双数据库存储层：SQLite 与 PostgreSQL。
// 全代码库 SQL 统一使用 `?` 占位符风格且字面量中不出现问号，PG 路径在执行前
// 统一改写为 $n；调用方不感知方言，仅稳定游标列由 Backend::seq_col 区分。
use super::*;
use sqlx::{
    postgres::{PgArguments, PgPoolOptions, PgRow},
    query::Query,
    sqlite::{
        SqliteArguments, SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow,
    },
    FromRow, PgPool, Postgres, Row, Sqlite, SqlitePool,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    pub(super) fn name(self) -> &'static str {
        match self {
            Backend::Sqlite => "sqlite",
            Backend::Postgres => "postgres",
        }
    }
    // 稳定游标列：SQLite 用内建 rowid；PostgreSQL 用基线建表中的自增 seq。
    pub(super) fn seq_col(self) -> &'static str {
        match self {
            Backend::Sqlite => "rowid",
            Backend::Postgres => "seq",
        }
    }
}

/// 查询参数值：覆盖当前全部用到的三种形态。
#[derive(Clone)]
pub(super) enum Val {
    S(String),
    I(i64),
    OptS(Option<String>),
    B(Vec<u8>),
}

impl Val {
    pub(super) fn s(v: impl Into<String>) -> Val {
        Val::S(v.into())
    }
    pub(super) fn i(v: i64) -> Val {
        Val::I(v)
    }
    fn bind_sqlite<'q>(
        &'q self,
        q: Query<'q, Sqlite, SqliteArguments<'q>>,
    ) -> Query<'q, Sqlite, SqliteArguments<'q>> {
        match self {
            Val::S(v) => q.bind(v),
            Val::I(v) => q.bind(*v),
            Val::OptS(v) => q.bind(v),
            Val::B(v) => q.bind(v),
        }
    }
    fn bind_pg<'q>(
        &'q self,
        q: Query<'q, Postgres, PgArguments>,
    ) -> Query<'q, Postgres, PgArguments> {
        match self {
            Val::S(v) => q.bind(v),
            Val::I(v) => q.bind(*v),
            Val::OptS(v) => q.bind(v),
            Val::B(v) => q.bind(v),
        }
    }
}

pub(super) enum Db {
    Sqlite(SqlitePool),
    Pg(PgPool),
}

impl Db {
    // 当前后端类型（运行时换库后随之变化）。
    pub(super) fn backend(&self) -> Backend {
        match self {
            Db::Sqlite(_) => Backend::Sqlite,
            Db::Pg(_) => Backend::Postgres,
        }
    }
    // 切换数据库前优雅关闭旧连接池。
    pub(super) async fn close(&self) {
        match self {
            Db::Sqlite(p) => p.close().await,
            Db::Pg(p) => p.close().await,
        }
    }
}

// 两后端统一的查询构造：|q, pool| 内书写后端无关的执行体，消除四份复制。
macro_rules! per_backend {
    ($db:expr, $sql:expr, $args:expr, |$q:ident, $pool:ident| $body:expr) => {
        match $db {
            Db::Sqlite($pool) => {
                let mut $q = sqlx::query::<Sqlite>($sql);
                for a in $args {
                    $q = a.bind_sqlite($q);
                }
                $body
            }
            Db::Pg($pool) => {
                let full = Self::pg_sql($sql);
                let mut $q = sqlx::query::<Postgres>(&full);
                for a in $args {
                    $q = a.bind_pg($q);
                }
                $body
            }
        }
    };
}

impl Db {
    // 约定：SQL 字面量中不出现 '?'，问号均为占位符（全代码库受此约束）。
    fn pg_sql(sql: &str) -> String {
        let mut out = String::with_capacity(sql.len() + 8);
        let mut n = 0usize;
        for c in sql.chars() {
            if c == '?' {
                n += 1;
                out.push('$');
                out.push_str(&n.to_string());
            } else {
                out.push(c);
            }
        }
        out
    }
    pub(super) async fn execute(&self, sql: &str, args: &[Val]) -> Result<()> {
        per_backend!(self, sql, args, |q, pool| {
            q.execute(pool).await?;
            Ok(())
        })
    }
    // 在单事务中执行多组语句：组内按序执行，任一失败整体回滚。
    // flows 与 bodies 的成对写入必须经此保持行/正文一致。
    pub(crate) async fn with_tx<S: AsRef<str>>(&self, statements: &[(S, Vec<Val>)]) -> Result<()> {
        match self {
            Db::Sqlite(pool) => {
                let mut tx = pool.begin().await?;
                for (sql, args) in statements {
                    let mut q = sqlx::query::<Sqlite>(sql.as_ref());
                    for a in args {
                        q = a.bind_sqlite(q);
                    }
                    q.execute(&mut *tx).await?;
                }
                tx.commit().await?;
                Ok(())
            }
            Db::Pg(pool) => {
                let mut tx = pool.begin().await?;
                for (sql, args) in statements {
                    let full = Self::pg_sql(sql.as_ref());
                    let mut q = sqlx::query::<Postgres>(&full);
                    for a in args {
                        q = a.bind_pg(q);
                    }
                    q.execute(&mut *tx).await?;
                }
                tx.commit().await?;
                Ok(())
            }
        }
    }
    pub(super) async fn fetch_one<T>(&self, sql: &str, args: &[Val]) -> Result<T>
    where
        T: for<'r> FromRow<'r, SqliteRow> + for<'r> FromRow<'r, PgRow>,
    {
        per_backend!(self, sql, args, |q, pool| Ok(T::from_row(
            &q.fetch_one(pool).await?
        )?))
    }
    pub(super) async fn fetch_optional<T>(&self, sql: &str, args: &[Val]) -> Result<Option<T>>
    where
        T: for<'r> FromRow<'r, SqliteRow> + for<'r> FromRow<'r, PgRow>,
    {
        per_backend!(self, sql, args, |q, pool| Ok(q
            .fetch_optional(pool)
            .await?
            .map(|r| T::from_row(&r))
            .transpose()?))
    }
    pub(super) async fn fetch_all<T>(&self, sql: &str, args: &[Val]) -> Result<Vec<T>>
    where
        T: for<'r> FromRow<'r, SqliteRow> + for<'r> FromRow<'r, PgRow>,
    {
        per_backend!(self, sql, args, |q, pool| Ok(q
            .fetch_all(pool)
            .await?
            .iter()
            .map(T::from_row)
            .collect::<sqlx::Result<Vec<_>>>()?))
    }
}

/// 行结构体：按列名取值，两种后端共用一套定义与取值逻辑。
macro_rules! dual_row {
    ($t:ident { $($f:ident : $ty:ty),+ $(,)? }) => {
        impl<'r> FromRow<'r, SqliteRow> for $t {
            fn from_row(r: &'r SqliteRow) -> sqlx::Result<Self> {
                Ok(Self { $($f: r.try_get(stringify!($f))?),+ })
            }
        }
        impl<'r> FromRow<'r, PgRow> for $t {
            fn from_row(r: &'r PgRow) -> sqlx::Result<Self> {
                Ok(Self { $($f: r.try_get(stringify!($f))?),+ })
            }
        }
    };
}

pub(super) struct ProjectRow {
    #[allow(dead_code)]
    pub(super) owner: String,
    pub(super) id: String,
    pub(super) name: String,
    pub(super) description: String,
    pub(super) http_port: i64,
    pub(super) socks_port: i64,
    pub(super) username: String,
    pub(super) password: String,
    pub(super) mitm: i64,
    pub(super) bind_addr: Option<String>,
    pub(super) connect_host: Option<String>,
}
pub(super) struct FlowRow {
    pub(super) state: String,
    pub(super) id: String,
    pub(super) created_at: i64,
    pub(super) method: String,
    pub(super) url: String,
    pub(super) title: String,
    pub(super) status: i64,
    pub(super) duration_ms: i64,
    pub(super) error: String,
    pub(super) request_truncated: i64,
    pub(super) response_truncated: i64,
    pub(super) truncated: i64,
}
pub(super) struct ReplayRow {
    pub(super) method: String,
    pub(super) state: String,
    pub(super) truncated: i64,
}

dual_row!(ProjectRow { id: String, owner: String, name: String, description: String, http_port: i64, socks_port: i64, username: String, password: String, mitm: i64, bind_addr: Option<String>, connect_host: Option<String> });
dual_row!(FlowRow {
    state: String,
    id: String,
    created_at: i64,
    method: String,
    url: String,
    title: String,
    status: i64,
    duration_ms: i64,
    error: String,
    request_truncated: i64,
    response_truncated: i64,
    truncated: i64
});
dual_row!(ReplayRow {
    method: String,
    state: String,
    truncated: i64
});

/// 正文行：request/response 原始字节（SQLite BLOB / PG BYTEA 均映射 Vec<u8>）。
pub(crate) struct BodyRow {
    pub(crate) request: Vec<u8>,
    pub(crate) response: Vec<u8>,
    pub(crate) replay_of: String,
}
impl<'r> FromRow<'r, SqliteRow> for BodyRow {
    fn from_row(r: &'r SqliteRow) -> sqlx::Result<Self> {
        Ok(Self {
            request: r.try_get::<Vec<u8>, _>("request")?,
            response: r.try_get::<Vec<u8>, _>("response")?,
            replay_of: r.try_get("replay_of")?,
        })
    }
}
impl<'r> FromRow<'r, PgRow> for BodyRow {
    fn from_row(r: &'r PgRow) -> sqlx::Result<Self> {
        Ok(Self {
            request: r.try_get::<Vec<u8>, _>("request")?,
            response: r.try_get::<Vec<u8>, _>("response")?,
            replay_of: r.try_get("replay_of")?,
        })
    }
}
impl Db {
    // 正文按行 upsert：flows 与 bodies 各自一条语句，同一连接先后写入。
    pub(crate) async fn upsert_body(
        &self,
        flow_id: &str,
        request: &[u8],
        response: &[u8],
        replay_of: &str,
    ) -> Result<()> {
        self.execute(
            "INSERT INTO bodies(flow_id,request,response,replay_of) VALUES(?,?,?,?) ON CONFLICT(flow_id) DO UPDATE SET request=excluded.request,response=excluded.response,replay_of=excluded.replay_of",
            &[Val::s(flow_id), Val::B(request.to_vec()), Val::B(response.to_vec()), Val::s(replay_of)],
        )
        .await
    }
    pub(crate) async fn read_body(&self, flow_id: &str) -> Result<Option<BodyRow>> {
        self.fetch_optional(
            "SELECT request,response,replay_of FROM bodies WHERE flow_id=?",
            &[Val::s(flow_id)],
        )
        .await
    }
}

pub(super) fn flow_json(r: &FlowRow) -> Value {
    json!({"state":r.state,"id":r.id,"created_at":r.created_at,"method":r.method,"url":r.url,"title":r.title,"status":r.status,"duration_ms":r.duration_ms,"error":r.error,"truncated":r.truncated!=0,"request_truncated":r.request_truncated!=0,"response_truncated":r.response_truncated!=0})
}

// 数据库选择：postgres:// 走 PostgreSQL；sqlite: 走连接串；其余按 SQLite 文件路径；
// 空值使用数据目录内默认库。连接失败直接报错，不自动切换数据库。
// 词法路径规范化（不触文件系统）：消解 . 与 .. 分量，保留符号链接原样。
pub(crate) fn normalize_path(p: &std::path::Path) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
// 转为绝对路径（data_dir 可能是相对路径，比较前必须统一基准）。
fn absolute(p: &std::path::Path) -> std::path::PathBuf {
    if p.is_absolute() {
        normalize_path(p)
    } else {
        normalize_path(&std::env::current_dir().unwrap_or_default().join(p))
    }
}
/// 解析 SQLite 路径并做穿越校验：结果必须位于数据目录内，返回绝对路径。
pub(crate) fn resolve_sqlite_path(
    input: &str,
    data_dir: &std::path::Path,
) -> Result<std::path::PathBuf> {
    let raw = std::path::Path::new(input);
    let resolved = if raw.is_absolute() {
        normalize_path(raw)
    } else {
        absolute(&data_dir.join(raw))
    };
    let root = absolute(data_dir);
    anyhow::ensure!(
        resolved.starts_with(&root),
        "SQLite 路径必须在数据目录内，拒绝越界路径: {input}"
    );
    anyhow::ensure!(!resolved.is_dir(), "SQLite 路径不能是目录: {input}");
    Ok(resolved)
}
/// 规范化数据库选择用于持久化：默认库为空串；数据目录内的 SQLite 存为相对数据目录的路径
/// （避免 .env 依赖当前工作目录）；PG 连接串原样保留。
pub(crate) fn canonical_target(raw: &str, data_dir: &std::path::Path) -> String {
    let target = raw.trim();
    if target.is_empty()
        || target.starts_with("postgres://")
        || target.starts_with("postgresql://")
        || target.starts_with("sqlite:")
    {
        return target.to_string();
    }
    let root = absolute(data_dir);
    match resolve_sqlite_path(target, data_dir) {
        Ok(resolved) if resolved == root.join("db/titangate.sqlite") => String::new(),
        Ok(resolved) => match resolved.strip_prefix(&root) {
            Ok(rel) => rel.to_string_lossy().into_owned(),
            Err(_) => target.to_string(),
        },
        // 越界：原样返回，交由 connect 拒绝并报错。
        Err(_) => target.to_string(),
    }
}

pub(super) async fn connect(database: &str, data_dir: &std::path::Path) -> Result<(Db, Backend)> {
    let target = database.trim();
    if target.starts_with("postgres://") || target.starts_with("postgresql://") {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(target)
            .await
            .context(
                "PostgreSQL 连接失败：请检查 --database 地址与凭据，服务不会自动回退 SQLite",
            )?;
        return Ok((Db::Pg(pool), Backend::Postgres));
    }
    let options = if let Some(rest) = target
        .strip_prefix("sqlite:")
        .map(|r| r.trim_start_matches("//"))
    {
        // sqlite: 连接串同样受数据目录约束；内存库会随切换/重启静默丢数据，一并拒绝。
        anyhow::ensure!(
            !rest.is_empty() && rest != ":memory:",
            "不支持 sqlite::memory:；请使用数据目录内的 SQLite 文件路径"
        );
        let path = resolve_sqlite_path(rest, data_dir)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        SqliteConnectOptions::new().filename(path)
    } else {
        // 路径穿越防护：解析后的绝对路径必须位于数据目录内。
        // 管理后台可在线切换数据库（并写入 .env 持久化），
        // 不能因此获得数据目录之外的任意文件写入能力。
        let path = if target.is_empty() {
            data_dir.join("db/titangate.sqlite")
        } else {
            resolve_sqlite_path(target, data_dir)?
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        SqliteConnectOptions::new().filename(path)
    }
    .create_if_missing(true)
    .journal_mode(SqliteJournalMode::Wal)
    .busy_timeout(std::time::Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .context("SQLite 连接失败：请检查 --database 路径")?;
    Ok((Db::Sqlite(pool), Backend::Sqlite))
}

/// 版本 1 为基线，等价于旧版「启动时 CREATE TABLE IF NOT EXISTS + PRAGMA 补列」的结果。
/// 整数列在 PostgreSQL 侧统一使用 BIGINT（代码按 i64 读取）；seq 为历史游标列。
const SQLITE_BASELINE: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,password TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,owner TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,http_port INTEGER UNIQUE NOT NULL,socks_port INTEGER UNIQUE NOT NULL,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,desired INTEGER NOT NULL DEFAULT 0,mitm INTEGER NOT NULL DEFAULT 1,bind_addr TEXT,connect_host TEXT)",
    "CREATE TABLE IF NOT EXISTS flows(id TEXT PRIMARY KEY,project TEXT NOT NULL,created_at INTEGER NOT NULL,method TEXT NOT NULL,url TEXT NOT NULL,status INTEGER NOT NULL,duration_ms INTEGER NOT NULL,error TEXT NOT NULL,truncated INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'completed',wrapped INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS flows_project_time ON flows(project,created_at DESC,id DESC)",
];
const PG_BASELINE: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,password TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,username TEXT NOT NULL,expires BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,seq BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,owner TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,http_port BIGINT UNIQUE NOT NULL,socks_port BIGINT UNIQUE NOT NULL,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,desired BIGINT NOT NULL DEFAULT 0,mitm BIGINT NOT NULL DEFAULT 1,bind_addr TEXT,connect_host TEXT)",
    "CREATE TABLE IF NOT EXISTS flows(id TEXT PRIMARY KEY,seq BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,project TEXT NOT NULL,created_at BIGINT NOT NULL,method TEXT NOT NULL,url TEXT NOT NULL,status BIGINT NOT NULL,duration_ms BIGINT NOT NULL,error TEXT NOT NULL,truncated BIGINT NOT NULL,state TEXT NOT NULL DEFAULT 'completed',wrapped BIGINT NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS flows_project_time ON flows(project,created_at DESC,id DESC)",
    "CREATE INDEX IF NOT EXISTS flows_project_cursor ON flows(project,created_at DESC,seq DESC)",
];
/// 版本 2：标题列与多维检索 blob（请求/响应头、请求/响应正文的小写前缀）。
/// 列新增走 add_column（存在即跳过）：迁移中断后可安全重跑，不会因重复列卡死启动。
const V2_COLUMNS: &[(&str, &str, &str, &str)] = &[
    (
        "flows",
        "title",
        "title TEXT NOT NULL DEFAULT ''",
        "title TEXT NOT NULL DEFAULT ''",
    ),
    (
        "flows",
        "search_head",
        "search_head TEXT NOT NULL DEFAULT ''",
        "search_head TEXT NOT NULL DEFAULT ''",
    ),
    (
        "flows",
        "search_body",
        "search_body TEXT NOT NULL DEFAULT ''",
        "search_body TEXT NOT NULL DEFAULT ''",
    ),
];
/// 迁移步骤：(版本, SQLite 语句, PG 语句, 幂等加列)。
/// 版本 3：URL/标题的检索副本列，入库存 Rust 全 Unicode 小写——
/// SQLite 的 SQL lower() 仅覆盖 ASCII，非 ASCII 检索词在两种后端会结果不一致。
const V3_COLUMNS: &[(&str, &str, &str, &str)] = &[
    (
        "flows",
        "search_url",
        "search_url TEXT NOT NULL DEFAULT ''",
        "search_url TEXT NOT NULL DEFAULT ''",
    ),
    (
        "flows",
        "search_title",
        "search_title TEXT NOT NULL DEFAULT ''",
        "search_title TEXT NOT NULL DEFAULT ''",
    ),
];
/// 版本 4：项目级接入地址（复制代理地址用），空=跟随全局 --public-host。
const V4_COLUMNS: &[(&str, &str, &str, &str)] = &[(
    "projects",
    "connect_host",
    "connect_host TEXT",
    "connect_host TEXT",
)];
/// 版本 5：报文正文入库（Yakit 式单库存储）。
/// flows 只留检索元数据；正文（原始字节 BLOB）随行入 bodies，按 flow_id 一对一。
const BODIES_SQLITE: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS bodies(flow_id TEXT PRIMARY KEY,request BLOB NOT NULL,response BLOB NOT NULL,replay_of TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS bodies_replay ON bodies(replay_of)",
];
const BODIES_PG: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS bodies(flow_id TEXT PRIMARY KEY,request BYTEA NOT NULL,response BYTEA NOT NULL,replay_of TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS bodies_replay ON bodies(replay_of)",
];
const V6_COLUMNS: &[(&str, &str, &str, &str)] = &[
    (
        "flows",
        "request_truncated",
        "request_truncated INTEGER NOT NULL DEFAULT 0",
        "request_truncated BIGINT NOT NULL DEFAULT 0",
    ),
    (
        "flows",
        "response_truncated",
        "response_truncated INTEGER NOT NULL DEFAULT 0",
        "response_truncated BIGINT NOT NULL DEFAULT 0",
    ),
];
const MIGRATIONS: &[(i64, &[&str], &[&str], &[(&str, &str, &str, &str)])] = &[
    (1, SQLITE_BASELINE, PG_BASELINE, &[]),
    (2, &[], &[], V2_COLUMNS),
    (3, &[], &[], V3_COLUMNS),
    (4, &[], &[], V4_COLUMNS),
    (5, BODIES_SQLITE, BODIES_PG, &[]),
    (6, &[], &[], V6_COLUMNS),
];

/// v0.1 时代靠启动时 PRAGMA 补列的基线列：(表, 列, SQLite 定义, PG 定义)。
/// 旧库接管时逐列补齐，任何中间版本的旧库都能收敛到基线。
const LEGACY_REPAIR: &[(&str, &str, &str, &str)] = &[
    (
        "projects",
        "mitm",
        "mitm INTEGER NOT NULL DEFAULT 1",
        "mitm BIGINT NOT NULL DEFAULT 1",
    ),
    ("projects", "bind_addr", "bind_addr TEXT", "bind_addr TEXT"),
    (
        "flows",
        "state",
        "state TEXT NOT NULL DEFAULT 'completed'",
        "state TEXT NOT NULL DEFAULT 'completed'",
    ),
    (
        "flows",
        "wrapped",
        "wrapped INTEGER NOT NULL DEFAULT 0",
        "wrapped BIGINT NOT NULL DEFAULT 0",
    ),
];

// 幂等加列：存在即跳过。表名/列名均为编译期常量，无注入面。
async fn add_column(
    db: &Db,
    backend: Backend,
    table: &str,
    column: &str,
    sqlite_def: &str,
    pg_def: &str,
) -> Result<()> {
    let exists = match backend {
        Backend::Sqlite => {
            // pragma_table_info 表值函数：只取列名，避免 PRAGMA 首列 cid 的整型解码。
            let rows: Vec<(String,)> = db
                .fetch_all(
                    &format!("SELECT name FROM pragma_table_info('{table}')"),
                    &[],
                )
                .await?;
            rows.iter().any(|r| r.0.eq_ignore_ascii_case(column))
        }
        Backend::Postgres => {
            let row: Option<(String,)> = db
                .fetch_optional(
                    &format!(
                        "SELECT column_name FROM information_schema.columns WHERE table_name='{table}' AND column_name='{column}'"
                    ),
                    &[],
                )
                .await?;
            row.is_some()
        }
    };
    if !exists {
        let def = match backend {
            Backend::Sqlite => sqlite_def,
            Backend::Postgres => pg_def,
        };
        db.execute(&format!("ALTER TABLE {table} ADD COLUMN {def}"), &[])
            .await?;
    }
    Ok(())
}

pub(super) async fn migrate(db: &Db, backend: Backend) -> Result<()> {
    db.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations(version BIGINT PRIMARY KEY,applied_at BIGINT NOT NULL)",
        &[],
    )
    .await?;
    // 旧版 SQLite 库无迁移表：检测到既有业务表且无迁移记录时，先补齐基线缺列
    // （v0.1 靠启动时 PRAGMA 补列，不同时期旧库缺列各异）再补记基线版本；
    // 全新库从版本 1 起正常执行。
    if backend == Backend::Sqlite {
        let has_tables: Option<(i64,)> = db
            .fetch_optional(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='flows'",
                &[],
            )
            .await?;
        let applied: (i64,) = db
            .fetch_one("SELECT COUNT(*) FROM schema_migrations", &[])
            .await?;
        if has_tables.is_some() && applied.0 == 0 {
            for &(table, column, sqlite_def, pg_def) in LEGACY_REPAIR {
                add_column(db, backend, table, column, sqlite_def, pg_def).await?;
            }
            db.execute(
                "INSERT INTO schema_migrations(version,applied_at) VALUES(1,?)",
                &[Val::i(now())],
            )
            .await?;
        }
    }
    let done: Vec<(i64,)> = db
        .fetch_all("SELECT version FROM schema_migrations", &[])
        .await?;
    let done: std::collections::HashSet<i64> = done.into_iter().map(|r| r.0).collect();
    for &(version, sqlite_script, pg_script, columns) in MIGRATIONS {
        if done.contains(&version) {
            continue;
        }
        for stmt in match backend {
            Backend::Sqlite => sqlite_script,
            Backend::Postgres => pg_script,
        } {
            db.execute(stmt, &[]).await?;
        }
        for &(table, column, sqlite_def, pg_def) in columns {
            add_column(db, backend, table, column, sqlite_def, pg_def).await?;
        }
        // 版本记录写入允许唯一冲突：迁移体已幂等，另一个实例并发完成同一版本时跳过。
        if let Err(e) = db
            .execute(
                "INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)",
                &[Val::i(version), Val::i(now())],
            )
            .await
        {
            let msg = e.to_string().to_lowercase();
            if !(msg.contains("unique") || msg.contains("duplicate")) {
                return Err(e);
            }
        }
        if version == 3 {
            // 既有行回填检索副本（Rust 小写，不依赖 SQL lower 的方言差异）。
            let rows: Vec<(String, String, String)> =
                db.fetch_all("SELECT id,url,title FROM flows", &[]).await?;
            for (id, url, title) in rows {
                db.execute(
                    "UPDATE flows SET search_url=?,search_title=? WHERE id=?",
                    &[
                        Val::s(url.to_lowercase()),
                        Val::s(title.to_lowercase()),
                        Val::s(id),
                    ],
                )
                .await?;
            }
        }
    }
    Ok(())
}
