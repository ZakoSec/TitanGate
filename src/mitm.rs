use super::*;
use std::collections::HashMap;

// HTTPS 中间人解密所需的根证书与站点证书签发器。
// 首次启动生成 TitanGate Root CA 并保存到 keys/，客户端导入该证书后即可解密 HTTPS。
pub(super) struct Mitm {
    // 仅用于签发：DN 与密钥和磁盘上的 ca.pem 保持一致，叶子证书可与之成链。
    ca: rcgen::Certificate,
    key: rcgen::KeyPair,
    pub(super) pem: String,
    pub(super) fingerprint: String,
    leaf_cache: std::sync::Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

pub(super) fn load_or_create(dir: &std::path::Path) -> Result<Mitm> {
    let cert_path = dir.join("keys/ca.pem");
    let key_path = dir.join("keys/ca-key.pem");
    let (ca, key, pem) = if cert_path.exists() {
        anyhow::ensure!(
            key_path.exists(),
            "CA 证书已存在但密钥缺失: {}",
            key_path.display()
        );
        let pem = std::fs::read_to_string(&cert_path)?;
        let key = rcgen::KeyPair::from_pem(&std::fs::read_to_string(&key_path)?)?;
        let params = rcgen::CertificateParams::from_ca_cert_pem(&pem)?;
        // 用同一密钥重新自签仅是为了拿到可签发的 Certificate 对象；
        // 主题、序列号与有效期均来自磁盘上的证书，签出的叶子仍与原 ca.pem 成链。
        (params.self_signed(&key)?, key, pem)
    } else {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "TitanGate Root CA");
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "TitanGate");
        let mut serial = [0u8; 16];
        OsRng.fill_bytes(&mut serial);
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(3650);
        let ca = params.self_signed(&key)?;
        let pem = ca.pem();
        std::fs::write(&cert_path, &pem)?;
        private_write(&key_path, key.serialize_pem().as_bytes())?;
        (ca, key, pem)
    };
    let fingerprint = ring::digest::digest(&ring::digest::SHA256, ca.der().as_ref())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    Ok(Mitm {
        ca,
        key,
        pem,
        fingerprint,
        leaf_cache: std::sync::Mutex::new(HashMap::new()),
    })
}

impl Mitm {
    // 为目标主机生成站点证书并构建 TLS 服务端配置（强制 ALPN http/1.1）。
    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let name = if let Ok(addr) = host.parse::<std::net::SocketAddr>() {
            addr.ip().to_string()
        } else if host.parse::<std::net::IpAddr>().is_ok() {
            host.to_string()
        } else {
            host.rsplit_once(':')
                .map(|(name, _)| name)
                .unwrap_or(host)
                .to_string()
        };
        // CertificateParams::new 自动区分 IP 与 DNS 并写入对应 SAN。
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()])?;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(397);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        // Required by strict RFC 5280 verification (e.g. newer Python/OpenSSL).
        params.use_authority_key_identifier_extension = true;
        let leaf_key = rcgen::KeyPair::generate()?;
        let cert = params.signed_by(&leaf_key, &self.ca, &self.key)?;
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
    pub(super) fn acceptor_for(&self, host: &str) -> Result<tokio_rustls::TlsAcceptor> {
        if let Some(config) = self.leaf_cache.lock().unwrap().get(host) {
            return Ok(tokio_rustls::TlsAcceptor::from(config.clone()));
        }
        let config = self.server_config(host)?;
        let mut cache = self.leaf_cache.lock().unwrap();
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(host.to_string(), config.clone());
        Ok(tokio_rustls::TlsAcceptor::from(config))
    }
}
