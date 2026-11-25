// 请求头原文捕获：hyper/reqwest 解析后 header 名统一变小写（http crate 规范化），
// 报文展示要与 burp/yakit 一致就必须在解析前拿原始字节。
// RawCapture 包在客户端连接外层：按 \r\n\r\n 截出请求头原文窗口，
// 首行必须是合法请求行（含 HTTP/ 标记）才入队，避免把请求正文/分片边界误当头部。
use super::*;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Mutex as StdMutex;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};

const HEAD_WINDOW_MAX: usize = 64 * 1024;
const HEAD_QUEUE_MAX: usize = 8;
const SEPARATOR: &[u8] = b"\r\n\r\n";

pub(super) type HeadQueue = Arc<StdMutex<VecDeque<Vec<u8>>>>;

pub(super) fn new_queue() -> HeadQueue {
    Arc::new(StdMutex::new(VecDeque::new()))
}

fn lock(q: &HeadQueue) -> std::sync::MutexGuard<'_, VecDeque<Vec<u8>>> {
    q.lock().unwrap_or_else(|e| e.into_inner())
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

// 首行为 "METHOD TARGET HTTP/x.y"（宽松：≥2 个空白分隔 token 且存在 HTTP/ 开头的 token）。
pub(super) fn is_request_head(head: &[u8]) -> bool {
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

/// 连接级捕获窗口：单字节流扫描，skip 模式丢弃超长正文，仅滚动保留 3 字节探测下一个 \r\n\r\n。
pub(super) struct RawCapture<S> {
    io: S,
    buf: Vec<u8>,
    skip_tail: Option<Vec<u8>>,
    heads: HeadQueue,
}

impl<S> RawCapture<S> {
    pub(super) fn new(io: S, heads: HeadQueue) -> Self {
        Self {
            io,
            buf: Vec::new(),
            skip_tail: None,
            heads,
        }
    }
}

impl<S> RawCapture<S> {
    fn push_head(&mut self, head: &[u8]) {
        let mut q = lock(&self.heads);
        if q.len() >= HEAD_QUEUE_MAX {
            q.pop_front();
        }
        q.push_back(head.to_vec());
    }
    fn feed(&mut self, data: &[u8]) {
        let mut rest = data;
        while !rest.is_empty() {
            if let Some(tail) = self.skip_tail.take() {
                // skip 模式：仅在 滚动尾 + 新数据 中找分隔符，避免把大正文整段堆进内存。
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
                if is_request_head(&head) {
                    self.push_head(&head);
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

// 取走最早一个有效请求头原文；排在前面的无效窗口（如正文分片）直接丢弃。
pub(super) fn take(heads: &HeadQueue) -> Option<String> {
    let mut q = lock(heads);
    loop {
        let raw = q.pop_front()?;
        if is_request_head(&raw) {
            return Some(String::from_utf8_lossy(&raw).into_owned());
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
        let n = buf.filled().len() - before;
        if n > 0 {
            let fresh = buf.filled()[before..].to_vec();
            this.feed(&fresh);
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
