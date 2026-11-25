// 请求头原文捕获：hyper/reqwest 解析后 header 名统一变小写（http crate 规范化），
// 报文展示要与 burp/yakit 一致就必须在解析前拿原始字节。
// RawCapture 包在连接外层，按请求边界截出原文窗口，与 hyper 的请求序号严格 FIFO。
// 对齐手段（防「把 A 的原文安到 B 头上」）：
// - 消费侧 take_for 校验请求行（方法+目标）与当前请求一致，不一致的窗口按残留丢弃；
// - Content-Length 请求体精确跳过，避免正文中的 \r\n\r\n（如 multipart）误判边界；
// - chunked 请求体无固定长度，帧界不可靠：置 poisoned 停止扫描，后续请求走规范化兜底；
// - CONNECT 头入队后本连接停止扫描（其后是隧道字节，与请求帧无关）。
use super::*;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Mutex as StdMutex;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};

const HEAD_WINDOW_MAX: usize = 64 * 1024;
const HEAD_QUEUE_MAX: usize = 8;
const SEPARATOR: &[u8] = b"\r\n\r\n";

#[derive(Default)]
pub(super) struct HeadState {
    queue: VecDeque<Vec<u8>>,
    // 帧界不可靠后置位：feed 停止扫描、push 拒收；已在队列中的头仍可被 take_for 取走。
    poisoned: bool,
}
pub(super) type HeadQueue = Arc<StdMutex<HeadState>>;

pub(super) fn new_queue() -> HeadQueue {
    Arc::new(StdMutex::new(HeadState::default()))
}

fn lock(q: &HeadQueue) -> std::sync::MutexGuard<'_, HeadState> {
    q.lock().unwrap_or_else(|e| e.into_inner())
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

// 首行为 "METHOD TARGET HTTP/x.y"（宽松：≥2 个空白分隔 token 且存在 HTTP/ 开头的 token）。
fn is_request_head(head: &[u8]) -> bool {
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| i + 2)
        .unwrap_or(head.len());
    let first = String::from_utf8_lossy(&head[..line_end]);
    let mut tokens = first.split_whitespace();
    tokens.next().is_some()
        && tokens.count() >= 1
        && first.split_whitespace().any(|t| t.starts_with("HTTP/"))
}

// 头部字段值（ASCII 大小写不敏感），仅用于 Content-Length / Transfer-Encoding 判定。
fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        line.split_once(':')
            .and_then(|(k, v)| k.trim().eq_ignore_ascii_case(name).then_some(v.trim()))
    })
}

/// 取走与当前请求（方法+目标）匹配的请求头原文；不匹配的残留窗口
/// （如被 hyper 拒绝的请求留下的头）直接丢弃，绝不错配给当前请求。
pub(super) fn take_for(heads: &HeadQueue, method: &str, target: &str) -> Option<String> {
    let mut q = lock(heads);
    while let Some(raw) = q.queue.pop_front() {
        let text = String::from_utf8_lossy(&raw);
        let mut parts = text.lines().next().unwrap_or("").split_whitespace();
        if parts.next() == Some(method) && parts.next() == Some(target) && is_request_head(&raw) {
            return Some(text.into_owned());
        }
    }
    None
}

/// 连接级捕获：单字节流扫描；skip 模式丢弃超长窗口，仅滚动保留 3 字节探测下一个 \r\n\r\n。
pub(super) struct RawCapture<S> {
    io: S,
    buf: Vec<u8>,
    skip_tail: Option<Vec<u8>>,
    // 请求体剩余跳过字节数（按已捕获头的 Content-Length 累计，含管线化情形）。
    body_skip: u64,
    active: bool,
    heads: HeadQueue,
}

impl<S> RawCapture<S> {
    pub(super) fn new(io: S, heads: HeadQueue) -> Self {
        Self {
            io,
            buf: Vec::new(),
            skip_tail: None,
            body_skip: 0,
            active: true,
            heads,
        }
    }
}

impl<S> RawCapture<S> {
    fn push_head(&mut self, head: &[u8]) {
        let text = String::from_utf8_lossy(head);
        let line = text.lines().next().unwrap_or("");
        // CONNECT 之后本连接即隧道：停止扫描，隧道字节与请求帧无关。
        if line.to_ascii_uppercase().starts_with("CONNECT ") {
            self.active = false;
        }
        if header_value(&text, "transfer-encoding")
            .map(|v| v.eq_ignore_ascii_case("chunked"))
            .unwrap_or(false)
        {
            // chunked 请求体无固定长度可跳：共享队列置 poisoned，本连接后续请求走兜底。
            let mut q = lock(&self.heads);
            q.poisoned = true;
        }
        if let Some(len) = header_value(&text, "content-length").and_then(|v| v.parse::<u64>().ok())
        {
            self.body_skip = self.body_skip.saturating_add(len);
        }
        let mut q = lock(&self.heads);
        if q.poisoned {
            return;
        }
        if q.queue.len() >= HEAD_QUEUE_MAX {
            // 溢出说明推入远超消费：丢弃新头让该请求走兜底，保住已排队头的对应关系。
            return;
        }
        q.queue.push_back(head.to_vec());
    }
    fn feed(&mut self, data: &[u8]) {
        if !self.active || lock(&self.heads).poisoned {
            return;
        }
        let mut rest = data;
        if self.body_skip > 0 {
            let n = (self.body_skip.min(rest.len() as u64)) as usize;
            rest = &rest[n..];
            self.body_skip -= n as u64;
            if rest.is_empty() {
                return;
            }
        }
        while !rest.is_empty() {
            if let Some(tail) = self.skip_tail.take() {
                // skip 模式：仅在 滚动尾 + 新数据 中找分隔符，避免把大窗口整段堆进内存。
                let mut hay = tail;
                hay.extend_from_slice(rest);
                match find_subsequence(&hay, SEPARATOR) {
                    Some(i) => {
                        rest = &rest[i + SEPARATOR.len() - (hay.len() - rest.len())..];
                        self.buf.clear();
                    }
                    None => {
                        let keep = hay.len() - (SEPARATOR.len() - 1);
                        self.skip_tail = Some(hay.split_off(keep));
                        return;
                    }
                }
                continue;
            }
            self.buf.extend_from_slice(rest);
            rest = &[];
            while let Some(i) = find_subsequence(&self.buf, SEPARATOR) {
                let head: Vec<u8> = self.buf[..i + SEPARATOR.len()].to_vec();
                self.buf.drain(..i + SEPARATOR.len());
                // 窗口首行不像请求行：视作正文/噪声分片，丢弃（take_for 校验兜底）。
                if is_request_head(&head) {
                    self.push_head(&head);
                    // 头之后若正文与头同批到达，缓冲区里的正文前缀同样计入
                    // Content-Length 跳过，避免吞掉 keep-alive 下一请求的请求行。
                    let n = (self.body_skip.min(self.buf.len() as u64)) as usize;
                    if n > 0 {
                        self.buf.drain(..n);
                        self.body_skip -= n as u64;
                    }
                }
            }
            if self.buf.len() > HEAD_WINDOW_MAX {
                // 窗口超限（大概率处于正文中间）：整体丢弃并进入 skip 模式。
                let keep = self.buf.len() - (SEPARATOR.len() - 1);
                self.skip_tail = Some(self.buf.split_off(keep));
                self.buf.clear();
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RawCapture<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            // 直接借用 ReadBuf 的新数据，不为捕获额外复制一份。
            this.feed(&buf.filled()[before..]);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RawCapture<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}
