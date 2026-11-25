// SOCKS5：用户名密码认证与 TCP CONNECT 转发。
use super::capture::save_record;
use super::Proxy;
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
    let target = format!("{host}:{port}");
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
            let result = tokio::io::copy_bidirectional(&mut socket, &mut remote).await;
            save_record(
                &p,
                &record_id,
                "completed",
                "SOCKS5",
                &target,
                200,
                began.elapsed().as_millis(),
                &result.err().map(|e| e.to_string()).unwrap_or_default(),
                String::new(),
                "TCP 转发，仅连接记录".into(),
                false,
                false,
            )
            .await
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
