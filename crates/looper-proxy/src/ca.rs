use base64::Engine;
use looper_core::{LooperError, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, Ia5String,
    IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

pub struct CertificateAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_cert_path: Option<PathBuf>,
    leaf_cache: RwLock<HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl CertificateAuthority {
    /// Load an existing CA from `dir/ca.crt` and `dir/ca.key`, or generate and save a new one.
    pub fn load_or_generate(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");

        if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)?;
            let key_pem = std::fs::read_to_string(&key_path)?;
            return Self::from_pem(cert_pem, &key_pem, Some(cert_path));
        }

        let ca = Self::generate_internal(Some(cert_path.clone()))?;
        std::fs::write(&cert_path, &ca.ca_cert_pem)?;
        let key_pem = ca.ca_key.serialize_pem();
        write_private_key(&key_path, &key_pem)?;
        Ok(ca)
    }

    /// Generate an ephemeral in-memory CA without touching disk.
    pub fn generate_in_memory() -> Result<Self> {
        Self::generate_internal(None)
    }

    fn generate_internal(ca_cert_path: Option<PathBuf>) -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Mashbox Looper Local CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Mashbox Labs");
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];

        let ca_key = KeyPair::generate()
            .map_err(|e| LooperError::Proxy(format!("failed to generate CA key: {e}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| LooperError::Proxy(format!("failed to self-sign CA cert: {e}")))?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().clone();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_cert_der,
            ca_cert_path,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    fn from_pem(cert_pem: String, key_pem: &str, ca_cert_path: Option<PathBuf>) -> Result<Self> {
        let ca_key = KeyPair::from_pem(key_pem)
            .map_err(|e| LooperError::Proxy(format!("failed to parse CA private key: {e}")))?;
        let params = CertificateParams::from_ca_cert_pem(&cert_pem)
            .map_err(|e| LooperError::Proxy(format!("failed to parse CA cert params: {e}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| LooperError::Proxy(format!("failed to reconstruct CA cert: {e}")))?;

        let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
        let ca_cert_der = rustls_pemfile::certs(&mut reader)
            .next()
            .ok_or_else(|| LooperError::Proxy("no certificate found in ca.crt".into()))?
            .map_err(|e| LooperError::Proxy(format!("failed to decode ca.crt DER: {e}")))?;

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem: cert_pem,
            ca_cert_der,
            ca_cert_path,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_cert_path(&self) -> Option<&Path> {
        self.ca_cert_path.as_deref()
    }

    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }

    /// Compute the standard base64-encoded SHA-256 digest of the CA's SubjectPublicKeyInfo (SPKI)
    /// DER bytes, suitable for Chromium's `--ignore-certificate-errors-spki-list` flag.
    pub fn ca_spki_sha256_b64(&self) -> Result<String> {
        let spki_der = self.ca_key.public_key_der();
        if spki_der.is_empty() {
            return Err(LooperError::Proxy(
                "CA SubjectPublicKeyInfo DER is empty".into(),
            ));
        }
        let digest = sha256(&spki_der);
        Ok(base64::engine::general_purpose::STANDARD.encode(digest))
    }

    /// Return a cached (or newly signed) `rustls::ServerConfig` for `host` (DNS name or IP).
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let normalized = normalize_host(host);
        if let Ok(cache) = self.leaf_cache.read() {
            if let Some(cfg) = cache.get(&normalized) {
                return Ok(Arc::clone(cfg));
            }
        }

        let cfg = self.build_leaf_server_config(&normalized)?;
        if let Ok(mut cache) = self.leaf_cache.write() {
            cache.insert(normalized, Arc::clone(&cfg));
        }
        Ok(cfg)
    }

    fn build_leaf_server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| LooperError::Proxy(format!("failed to init leaf cert params: {e}")))?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            let dns = Ia5String::try_from(host.to_string())
                .map_err(|e| LooperError::Proxy(format!("invalid DNS SAN '{host}': {e}")))?;
            params.subject_alt_names.push(SanType::DnsName(dns));
        }

        let leaf_key = KeyPair::generate()
            .map_err(|e| LooperError::Proxy(format!("failed to generate leaf key: {e}")))?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| LooperError::Proxy(format!("failed to sign leaf cert for {host}: {e}")))?;

        let cert_chain = vec![leaf_cert.der().clone(), self.ca_cert_der.clone()];
        let key_der = PrivateKeyDer::try_from(leaf_key.serialize_der())
            .map_err(|e| LooperError::Proxy(format!("invalid leaf private key DER: {e}")))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| LooperError::Proxy(format!("rustls protocol versions error: {e}")))?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .map_err(|e| LooperError::Proxy(format!("rustls server config error: {e}")))?;
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Ok(Arc::new(server_config))
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

fn write_private_key(path: &Path, pem: &str) -> Result<()> {
    std::fs::write(path, pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (`#![forbid(unsafe_code)]`).
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
