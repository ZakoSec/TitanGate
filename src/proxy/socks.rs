// SOCKS5：用户名密码认证与 TCP CONNECT 转发。
use super::capture::save_record;
use super::{
    inner::{self, Prefixed},
    Proxy,
};
use crate::*;

pub(super) async fn socks_connection(p: Proxy, mut socket: TcpStream) -> Result<()> {
    let began = Instant::now();
    let version = socket.read_u8().await?;
    anyhow::ensure!(version == 5, "SOCKS version");
    let n = socket.read_u8().await?;
    let mut methods = vec![0; n as usize];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&2) {
        socket.write_all(&[5, 255]).await?;
        return Ok(());
    }
    socket.write_all(&[5, 2]).await?;
    anyhow::ensure!(socket.read_u8().await? == 1, "auth version");
    let n = socket.read_u8().await?;
    let mut user = vec![0; n as usize];
    socket.read_exact(&mut user).await?;
    let n = socket.read_u8().await?;
    let mut password = vec![0; n as usize];
    socket.read_exact(&mut password).await?;
    if user != p.username.as_bytes() || password != p.password.as_bytes() {
        socket.write_all(&[1, 1]).await?;
        return Ok(());
    }
    socket.write_all(&[1, 0]).await?;
    let mut head = [0; 4];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 1 || head[2] != 0 {
        socket.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let host = match head[3] {
        1 => {
            let mut b = [0; 4];
            socket.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        3 => {
            let n = socket.read_u8().await?;
            let mut b = vec![0; n as usize];
            socket.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        4 => {
            let mut b = [0; 16];
            socket.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => anyhow::bail!("address type"),
    };
    let port = socket.read_u16().await?;
    let target = inner::authority(&host, port);
    let record_id = uuid::Uuid::new_v4().to_string();
    save_record(
        &p,
        &record_id,
        "connecting",
        "SOCKS5",
        &target,
        0,
        0,
        "",
        String::new(),
        "正在建立 TCP 连接".into(),
        false,
        false,
    )
    .await;
    match TcpStream::connect((host.as_str(), port)).await {
        Ok(mut remote) => {
            save_record(
                &p,
                &record_id,
                "active",
                "SOCKS5",
                &target,
                200,
                0,
                "",
                String::new(),
                "TCP 连接中，仅记录连接信息".into(),
                false,
                false,
            )
            .await;
            socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let (prefix, protocol) = sniff(&mut socket, &remote).await?;
            let captured = protocol == Protocol::Http || (protocol == Protocol::Tls && p.mitm);
            if captured {
                save_record(
                    &p,
                    &record_id,
                    "active",
                    "SOCKS5",
                    &target,
                    200,
                    0,
                    "",
                    String::new(),
                    "内层 HTTP 请求单独记录".into(),
                    false,
                    true,
                )
                .await;
            }
            let peer = remote.peer_addr()?;
            let result = if captured {
                // Reuse the selected destination for all parsed HTTP transactions.
                drop(remote);
                let stream = Prefixed::new(prefix, socket);
                if protocol == Protocol::Tls {
                    decrypted(&p, stream, &host, port, peer).await
                } else {
                    inner::serve(p.clone(), stream, "http", &host, port, peer).await
                }
            } else {
                match remote.write_all(&prefix).await {
                    Ok(()) => tokio::io::copy_bidirectional(&mut socket, &mut remote)
                        .await
                        .map(|_| ())
                        .map_err(anyhow::Error::from),
                    Err(e) => Err(e.into()),
                }
            };
            let error = result.err().map(|e| format!("{e:#}")).unwrap_or_default();
            save_record(
                &p,
                &record_id,
                "completed",
                "SOCKS5",
                &target,
                if error.is_empty() { 200 } else { 502 },
                began.elapsed().as_millis(),
                &error,
                String::new(),
                if captured {
                    "内层 HTTP 请求单独记录"
                } else if protocol == Protocol::Tls {
                    "TLS 隧道，HTTPS 解密未开启"
                } else {
                    "TCP 转发，仅连接记录"
                }
                .into(),
                false,
                captured && error.is_empty(),
            )
            .await;
        }
        Err(e) => {
            socket.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            save_record(
                &p,
                &record_id,
                "completed",
                "SOCKS5",
                &target,
                502,
                began.elapsed().as_millis(),
                &e.to_string(),
                String::new(),
                String::new(),
                false,
                false,
            )
            .await
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Http,
    Tls,
    Other,
}

fn classify(prefix: &[u8]) -> Option<Protocol> {
    let first = *prefix.first()?;
    if first == 0x16 {
        return if prefix.len() < 3 {
            None
        } else {
            Some(if prefix[1] == 3 && prefix[2] <= 4 {
                Protocol::Tls
            } else {
                Protocol::Other
            })
        };
    }
    if !first.is_ascii_alphabetic() || prefix.starts_with(b"PRI ") {
        return Some(Protocol::Other);
    }
    if let Some(end) = prefix.iter().position(|b| *b == b'\n') {
        let line = std::str::from_utf8(&prefix[..end]).ok();
        let fields = line
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .unwrap_or_default();
        return Some(
            if fields.len() == 3 && matches!(fields[2], "HTTP/1.0" | "HTTP/1.1") {
                Protocol::Http
            } else {
                Protocol::Other
            },
        );
    }
    if prefix.len() >= 8192 {
        Some(Protocol::Other)
    } else {
        None
    }
}

async fn sniff(socket: &mut TcpStream, remote: &TcpStream) -> Result<(Vec<u8>, Protocol)> {
    let mut prefix = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(protocol) = classify(&prefix) {
            return Ok((prefix, protocol));
        }
        let mut buf = [0; 1024];
        let mut greeting = [0; 1];
        let count = tokio::select! {
            biased;
            result = socket.read(&mut buf) => result?,
            _ = remote.peek(&mut greeting) => return Ok((prefix, Protocol::Other)),
            _ = tokio::time::sleep_until(deadline) => return Ok((prefix, Protocol::Other)),
        };
        if count == 0 {
            return Ok((prefix, Protocol::Other));
        }
        prefix.extend_from_slice(&buf[..count]);
    }
}

async fn decrypted(
    p: &Proxy,
    stream: Prefixed<TcpStream>,
    host: &str,
    port: u16,
    peer: std::net::SocketAddr,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let accepted = tokio::time::timeout_at(
        deadline,
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
    )
    .await
    .context("客户端 TLS ClientHello 超时")?
    .context("读取客户端 TLS ClientHello 失败")?;
    // SNI matters when the SOCKS client resolved the target locally and sent an IP.
    let name = accepted
        .client_hello()
        .server_name()
        .unwrap_or(host)
        .to_string();
    let acceptor = p.app.mitm.acceptor_for(&inner::authority(&name, port))?;
    let tls = tokio::time::timeout_at(deadline, accepted.into_stream(acceptor.config().clone()))
        .await
        .context("客户端 TLS 握手超时")?
        .context("客户端 TLS 握手失败，请确认已信任网关 CA")?;
    inner::serve(p.clone(), tls, "https", &name, port, peer).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_fragmented_http_tls_and_raw_protocols() {
        assert_eq!(classify(b"G"), None);
        assert_eq!(classify(b"GET / HTTP/1.1\r\n"), Some(Protocol::Http));
        assert_eq!(classify(b"POST /upload HTTP/1.0\r\n"), Some(Protocol::Http));
        assert_eq!(classify(b"\x16\x03"), None);
        assert_eq!(classify(b"\x16\x03\x01"), Some(Protocol::Tls));
        assert_eq!(classify(b"\x16\x42\x00"), Some(Protocol::Other));
        assert_eq!(classify(b"SSH-2.0-test\r\n"), Some(Protocol::Other));
        assert_eq!(classify(b"PRI * HTTP/2.0\r\n"), Some(Protocol::Other));
        assert_eq!(classify(b"\0\xff"), Some(Protocol::Other));
    }
}
