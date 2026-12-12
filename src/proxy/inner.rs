// HTTP/1 carried inside an authenticated SOCKS connection.
use super::{capture::save_record, head_text, http::forward_http, Proxy};
use crate::*;
use std::{
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct InnerProxy {
    proxy: Proxy,
    origin: url::Url,
    client: reqwest::Client,
}

pub(super) fn authority(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(super) async fn serve<S>(
    p: Proxy,
    io: S,
    scheme: &str,
    host: &str,
    port: u16,
    peer: std::net::SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // The URL controls TLS verification/SNI, but DNS is pinned to the destination
    // that SOCKS already connected to. Host headers never choose a new target.
    let origin = url::Url::parse(&format!("{scheme}://{}/", authority(host, port)))?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve(origin.host_str().context("SOCKS target has no host")?, peer)
        .build()?;
    let heads = rawhead::new_queue();
    let p = Proxy {
        heads: heads.clone(),
        ..p
    };
    let state = Arc::new(InnerProxy {
        proxy: p,
        origin,
        client,
    });
    let router = Router::new().fallback(request).with_state(state);
    hyper::server::conn::http1::Builder::new()
        .serve_connection(
            hyper_util::rt::TokioIo::new(rawhead::RawCapture::new(io, heads)),
            hyper_util::service::TowerToHyperService::new(router),
        )
        .await?;
    Ok(())
}

async fn request(State(state): State<Arc<InnerProxy>>, req: axum::extract::Request) -> Response {
    let uri = req.uri().to_string();
    if req.method() == axum::http::Method::CONNECT || uri.len() > 8192 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut target = state.origin.clone();
    target.set_path(req.uri().path());
    target.set_query(req.uri().query());
    let method = req.method().to_string();
    let record_id = uuid::Uuid::new_v4().to_string();
    let began = Instant::now();
    let head = head_text(&state.proxy, &method, &uri, req.headers());
    save_record(
        &state.proxy,
        &record_id,
        "connecting",
        &method,
        target.as_str(),
        0,
        0,
        "",
        head.clone(),
        "正在建立上游连接".into(),
        false,
        false,
    )
    .await;
    forward_http(
        state.proxy.clone(),
        req,
        record_id,
        target.into(),
        began,
        head,
        state.client.clone(),
    )
    .await
}

// Sniffed bytes are replayed exactly once before reading the remaining stream.
// This is also used before TLS acceptance so a fragmented ClientHello is intact.
pub(super) struct Prefixed<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    io: S,
}
impl<S> Prefixed<S> {
    pub(super) fn new(prefix: Vec<u8>, io: S) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            io,
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let offset = this.prefix.position() as usize;
        let prefix = this.prefix.get_ref();
        if offset < prefix.len() {
            let count = buf.remaining().min(prefix.len() - offset);
            buf.put_slice(&prefix[offset..offset + count]);
            this.prefix.set_position((offset + count) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn prefix_replays_binary_without_loss_or_duplication() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"tail").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut stream = Prefixed::new(vec![0x16, 3, 1, 0xff], reader);
        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, b"\x16\x03\x01\xfftail");
        assert_eq!(authority("::1", 443), "[::1]:443");
    }
}
