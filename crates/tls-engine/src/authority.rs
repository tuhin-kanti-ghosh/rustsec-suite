use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::{ClientHello, ResolvesServerCert},
};
use time::{Duration, OffsetDateTime};

use crate::{CaMaterial, TlsError, ca::CA_COMMON_NAME};

const LEAF_VALIDITY_DAYS: i64 = 7;
/// Re-mint leaves before their 7-day validity lapses (1 day of margin).
#[allow(clippy::duration_suboptimal_units)] // from_days is not const-stable yet
const LEAF_RENEW_AFTER: std::time::Duration = std::time::Duration::from_secs(6 * 24 * 60 * 60);
const MAX_CACHED_HOSTS: usize = 256;

// ring's default_provider is deprecated in rustls >= 0.23.48 only because it
// lacks post-quantum key exchange; interception pins ECDHE+P-256, so the ring
// provider remains the right portability/simplicity trade-off here.
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

struct Inner {
    provider: Arc<rustls::crypto::CryptoProvider>,
    ca_cert_der: CertificateDer<'static>,
    issuer_params: CertificateParams,
    issuer_key: KeyPair,
    leaves: Mutex<HashMap<String, (std::time::Instant, Arc<rustls::sign::CertifiedKey>)>>,
}

impl Inner {
    fn leaf_for(&self, host: &str) -> Result<Arc<rustls::sign::CertifiedKey>, TlsError> {
        let key = normalize_host_name(host);
        {
            let cache = self
                .leaves
                .lock()
                .map_err(|_| TlsError::Crypto("leaf cache lock poisoned".into()))?;
            if let Some((minted_at, existing)) = cache.get(&key)
                && minted_at.elapsed() < LEAF_RENEW_AFTER
            {
                return Ok(Arc::clone(existing));
            }
        }
        let mut params = CertificateParams::new(vec![key.clone()])
            .map_err(|e| TlsError::Crypto(format!("leaf params: {e}")))?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, key.as_str());
        let now = OffsetDateTime::now_utc();
        params.not_before = now;
        params.not_after = now + Duration::days(LEAF_VALIDITY_DAYS);
        let leaf_key =
            KeyPair::generate().map_err(|e| TlsError::Crypto(format!("leaf key: {e}")))?;
        let issuer = Issuer::new(self.issuer_params.clone(), &self.issuer_key);
        let leaf = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| TlsError::Crypto(format!("leaf signing: {e}")))?;
        let signing_key = self
            .provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))
            .map_err(|e| TlsError::Crypto(format!("leaf signing key: {e}")))?;
        let certified = Arc::new(rustls::sign::CertifiedKey::new(
            vec![
                CertificateDer::from(leaf.der().to_vec()),
                self.ca_cert_der.clone(),
            ],
            signing_key,
        ));
        let mut cache = self
            .leaves
            .lock()
            .map_err(|_| TlsError::Crypto("leaf cache lock poisoned".into()))?;
        if cache.len() >= MAX_CACHED_HOSTS {
            cache.clear();
        }
        cache.insert(key, (std::time::Instant::now(), Arc::clone(&certified)));
        Ok(certified)
    }
}

struct HostResolver {
    inner: Arc<Inner>,
    connect_host: String,
}

impl std::fmt::Debug for HostResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostResolver")
            .field("connect_host", &self.connect_host)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for HostResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if let Some(sni) = hello.server_name()
            && normalize_host_name(sni) != normalize_host_name(&self.connect_host)
        {
            return None;
        }
        self.inner.leaf_for(&self.connect_host).ok()
    }
}

fn normalize_host_name(host: &str) -> String {
    rustsec_common::normalize_host(host)
}

/// Production upstream client configuration: OS native roots only, ALPN
/// `http/1.1`. Shared by `InterceptionAuthority::new` and direct sends.
pub fn upstream_client_config() -> Result<Arc<ClientConfig>, TlsError> {
    build_client_config(&[])
}

fn build_client_config(
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, TlsError> {
    let mut roots = RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    let mut native_usable = 0usize;
    for cert in &loaded.certs {
        if roots.add(cert.clone()).is_ok() {
            native_usable += 1;
        }
    }
    if native_usable == 0 && loaded.certs.is_empty() {
        return Err(TlsError::Crypto(
            "no native root certificates could be loaded for upstream verification".into(),
        ));
    }
    for extra in extra_roots {
        roots
            .add(extra.clone())
            .map_err(|e| TlsError::InvalidData(format!("extra root certificate rejected: {e}")))?;
    }
    let mut config = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Crypto(format!("client config protocols: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// TLS interception authority: mints per-host leaves from the local CA and
/// builds validated upstream client configurations.
pub struct InterceptionAuthority {
    inner: Arc<Inner>,
    client_config: Arc<ClientConfig>,
    server_configs: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl std::fmt::Debug for InterceptionAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptionAuthority")
            .finish_non_exhaustive()
    }
}

impl InterceptionAuthority {
    pub fn new(material: &CaMaterial) -> Result<Self, TlsError> {
        Self::build(material, &[])
    }

    /// Test constructor: additionally trust the given roots for upstream
    /// verification. Production call sites must use [`Self::new`].
    pub fn with_extra_roots(
        material: &CaMaterial,
        extra: &[CertificateDer<'static>],
    ) -> Result<Self, TlsError> {
        Self::build(material, extra)
    }

    fn build(
        material: &CaMaterial,
        extra_roots: &[CertificateDer<'static>],
    ) -> Result<Self, TlsError> {
        let issuer_key = KeyPair::from_pem(&material.key_pem)
            .map_err(|e| TlsError::InvalidData(format!("unparsable CA key: {e}")))?;
        let mut issuer_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| TlsError::Crypto(format!("issuer params: {e}")))?;
        issuer_params
            .distinguished_name
            .push(DnType::CommonName, CA_COMMON_NAME);
        let inner = Arc::new(Inner {
            provider: ring_provider(),
            ca_cert_der: CertificateDer::from(material.cert_der().to_vec()),
            issuer_params,
            issuer_key,
            leaves: Mutex::new(HashMap::new()),
        });
        Ok(Self {
            inner,
            client_config: build_client_config(extra_roots)?,
            server_configs: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn server_config_for(&self, host: &str) -> Arc<ServerConfig> {
        let key = normalize_host_name(host);
        {
            match self.server_configs.lock() {
                Ok(cache) => {
                    if let Some(existing) = cache.get(&key) {
                        return Arc::clone(existing);
                    }
                }
                Err(poisoned) => {
                    if let Some(existing) = poisoned.into_inner().get(&key) {
                        return Arc::clone(existing);
                    }
                }
            }
        }
        let resolver = Arc::new(HostResolver {
            inner: Arc::clone(&self.inner),
            connect_host: key.clone(),
        });
        let mut config = ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("ring provider supports safe default protocol versions")
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        match self.server_configs.lock() {
            Ok(mut cache) => {
                if cache.len() >= MAX_CACHED_HOSTS {
                    cache.clear();
                }
                cache.insert(key, Arc::clone(&config));
            }
            Err(poisoned) => {
                poisoned.into_inner().insert(key, Arc::clone(&config));
            }
        }
        config
    }

    #[must_use]
    pub fn client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.client_config)
    }

    /// Parses a CONNECT host into a rustls server name (DNS or IP).
    #[must_use]
    pub fn server_name(host: &str) -> Option<ServerName<'static>> {
        ServerName::try_from(normalize_host_name(host)).ok()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::pki_types::{CertificateDer, ServerName};
    use tokio::io::duplex;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;
    use crate::generate_ca;

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn trusting_client(ca_der: &[u8]) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    async fn handshake(
        authority: &InterceptionAuthority,
        client_config: Arc<rustls::ClientConfig>,
        connect_host: &str,
        sni: &str,
    ) -> Result<(), String> {
        let (client_io, server_io) = duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(authority.server_config_for(connect_host));
        let server = tokio::spawn(async move { acceptor.accept(server_io).await });
        let connector = TlsConnector::from(client_config);
        let name = ServerName::try_from(sni.to_owned()).unwrap();
        let client = connector
            .connect(name, client_io)
            .await
            .map_err(|e| format!("client: {e}"))?;
        let alpn = client.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));
        server
            .await
            .map_err(|e| format!("server task: {e}"))?
            .map_err(|e| format!("server: {e}"))?;
        Ok(())
    }

    #[test]
    fn server_config_is_cached_per_host() {
        let dir = private_tempdir();
        let material = generate_ca(dir.path(), false).unwrap();
        let authority = InterceptionAuthority::new(&material).unwrap();
        let a = authority.server_config_for("Example.COM");
        let b = authority.server_config_for("example.com.");
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[tokio::test]
    async fn minted_leaf_handshakes_with_ca_as_anchor() {
        let dir = private_tempdir();
        let material = generate_ca(dir.path(), false).unwrap();
        let client = trusting_client(material.cert_der());
        let authority = InterceptionAuthority::new(&material).unwrap();
        handshake(&authority, client, "localhost", "localhost")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn wrong_anchor_is_rejected() {
        let dir = private_tempdir();
        let other_dir = private_tempdir();
        let material = generate_ca(dir.path(), false).unwrap();
        let other_ca = generate_ca(other_dir.path(), false).unwrap();
        let client = trusting_client(other_ca.cert_der());
        let authority = InterceptionAuthority::new(&material).unwrap();
        assert!(
            handshake(&authority, client, "localhost", "localhost")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn sni_mismatch_is_refused() {
        let dir = private_tempdir();
        let material = generate_ca(dir.path(), false).unwrap();
        let client = trusting_client(material.cert_der());
        let authority = InterceptionAuthority::new(&material).unwrap();
        assert!(
            handshake(&authority, client, "localhost", "other.example")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn extra_roots_verify_a_foreign_leaf() {
        let mitm_dir = private_tempdir();
        let origin_dir = private_tempdir();
        let mitm = generate_ca(mitm_dir.path(), false).unwrap();
        let origin_ca = generate_ca(origin_dir.path(), false).unwrap();
        let origin_authority =
            InterceptionAuthority::new(&crate::load_ca(origin_dir.path()).unwrap()).unwrap();
        let mitm_authority = InterceptionAuthority::with_extra_roots(
            &mitm,
            &[CertificateDer::from(origin_ca.cert_der().to_vec())],
        )
        .unwrap();
        // Client side of the MITM->origin hop: MITM client config against the
        // origin's server config must verify via the extra root.
        let (client_io, server_io) = duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(origin_authority.server_config_for("127.0.0.1"));
        let server = tokio::spawn(async move { acceptor.accept(server_io).await });
        let connector = TlsConnector::from(mitm_authority.client_config());
        let name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
        let client_stream = connector
            .connect(name, client_io)
            .await
            .expect("MITM client config must verify the origin leaf via extra roots");
        let server_result = server.await;
        drop(client_stream);
        assert!(matches!(server_result, Ok(Ok(_))));
    }

    #[tokio::test]
    async fn native_upstream_config_rejects_foreign_ca() {
        let dir = private_tempdir();
        let material = generate_ca(dir.path(), false).unwrap();
        let origin = InterceptionAuthority::new(&material).unwrap();
        let config = super::upstream_client_config().unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let (client_io, server_io) = duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(origin.server_config_for("127.0.0.1"));
        let server = tokio::spawn(async move { acceptor.accept(server_io).await });
        let connector = TlsConnector::from(config);
        let name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
        assert!(connector.connect(name, client_io).await.is_err());
        let _ = server.await;
    }
}
