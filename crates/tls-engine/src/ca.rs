use std::{
    fs,
    path::{Path, PathBuf},
};

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustsec_common::{CaInfo, ensure_private_dir, write_private_file_atomic};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::TlsError;

const CA_DIR_NAME: &str = "ca";
const CERT_FILE: &str = "rustsec-ca.crt";
const KEY_FILE: &str = "rustsec-ca.key";
const CA_COMMON_NAME: &str = "RustSec Suite Local CA";
const CA_VALIDITY_DAYS: i64 = 3650;

/// Generated or loaded CA material. The key is only ever written to its
/// private file; it is not exposed through accessors beyond this crate's
/// leaf-signing use in later modules.
pub struct CaMaterial {
    info: CaInfo,
    cert_der: Vec<u8>,
    cert_pem: String,
    // Read by authority.rs leaf signing (Task 2).
    #[allow(dead_code)]
    key_pem: String,
}

impl CaMaterial {
    #[must_use]
    pub fn info(&self) -> &CaInfo {
        &self.info
    }

    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }
}

impl std::fmt::Debug for CaMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaMaterial")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

#[must_use]
pub fn certificate_pem(material: &CaMaterial) -> String {
    material.cert_pem.clone()
}

fn ca_paths(data_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let dir = data_dir.join(CA_DIR_NAME);
    (dir.clone(), dir.join(CERT_FILE), dir.join(KEY_FILE))
}

fn fingerprint(der: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(64);
    for byte in &digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn ca_params() -> Result<CertificateParams, TlsError> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| TlsError::Crypto(e.to_string()))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    let now = OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + Duration::days(CA_VALIDITY_DAYS);
    Ok(params)
}

pub fn generate_ca(data_dir: &Path, replace: bool) -> Result<CaMaterial, TlsError> {
    let (dir, cert_path, key_path) = ca_paths(data_dir);
    ensure_private_dir(&dir)?;
    if (cert_path.exists() || key_path.exists()) && !replace {
        return Err(TlsError::AlreadyExists);
    }
    let params = ca_params()?;
    let key_pair =
        KeyPair::generate().map_err(|e| TlsError::Crypto(format!("key generation: {e}")))?;
    let certificate = params
        .self_signed(&key_pair)
        .map_err(|e| TlsError::Crypto(format!("certificate generation: {e}")))?;
    let cert_der = certificate.der().to_vec();
    let cert_pem = certificate.pem();
    let key_pem = key_pair.serialize_pem();
    write_private_file_atomic(&cert_path, cert_pem.as_bytes())?;
    write_private_file_atomic(&key_path, key_pem.as_bytes())?;
    let created_at = DateTime::<Utc>::from_timestamp(params.not_before.unix_timestamp(), 0)
        .ok_or_else(|| TlsError::Crypto("CA not-before out of range".into()))?;
    Ok(CaMaterial {
        info: CaInfo {
            fingerprint: fingerprint(&cert_der),
            created_at,
        },
        cert_der,
        cert_pem,
        key_pem,
    })
}

pub fn load_ca(data_dir: &Path) -> Result<CaMaterial, TlsError> {
    let (_dir, cert_path, key_path) = ca_paths(data_dir);
    let cert_exists = cert_path.exists();
    let key_exists = key_path.exists();
    if !cert_exists && !key_exists {
        return Err(TlsError::NotGenerated);
    }
    if !cert_exists || !key_exists {
        return Err(TlsError::InvalidData(
            "partial CA files in the ca directory; regenerate the CA".into(),
        ));
    }
    let cert_pem = fs::read_to_string(&cert_path)?;
    let key_pem = fs::read_to_string(&key_path)?;
    let cert_der = pem_to_der(&cert_pem)
        .ok_or_else(|| TlsError::InvalidData("unparsable CA certificate".into()))?;
    // Validates the key parses; leaf signing is rebuilt from it in authority.rs.
    let _ = KeyPair::from_pem(&key_pem)
        .map_err(|e| TlsError::InvalidData(format!("unparsable CA key: {e}")))?;
    let created_at = parse_not_before(&cert_der)?;
    Ok(CaMaterial {
        info: CaInfo {
            fingerprint: fingerprint(&cert_der),
            created_at,
        },
        cert_der,
        cert_pem,
        key_pem,
    })
}

pub fn ca_status(data_dir: &Path) -> Result<Option<CaInfo>, TlsError> {
    let (_dir, cert_path, key_path) = ca_paths(data_dir);
    if !cert_path.exists() && !key_path.exists() {
        return Ok(None);
    }
    if !cert_path.exists() || !key_path.exists() {
        return Err(TlsError::InvalidData(
            "partial CA files in the ca directory; regenerate the CA".into(),
        ));
    }
    let cert_pem = fs::read_to_string(&cert_path)?;
    let cert_der = pem_to_der(&cert_pem)
        .ok_or_else(|| TlsError::InvalidData("unparsable CA certificate".into()))?;
    Ok(Some(CaInfo {
        fingerprint: fingerprint(&cert_der),
        created_at: parse_not_before(&cert_der)?,
    }))
}

/// Minimal DER walk to the `notBefore` value of an X.509 certificate.
fn parse_not_before(der: &[u8]) -> Result<DateTime<Utc>, TlsError> {
    let invalid = || TlsError::InvalidData("cannot read CA certificate validity".into());
    let mut reader = DerReader::new(der);
    let outer = reader.read_tlv().ok_or_else(invalid)?;
    if outer.0 != 0x30 {
        return Err(invalid());
    }
    let mut tbs = DerReader::new(outer.1);
    let tbs_content = tbs
        .read_tlv()
        .filter(|tlv| tlv.0 == 0x30)
        .ok_or_else(invalid)?
        .1;
    let mut fields = DerReader::new(tbs_content);
    // Optional [0] explicit version.
    let first = fields.read_tlv().ok_or_else(invalid)?;
    if first.0 == 0xa0 {
        let _ = fields.read_tlv().ok_or_else(invalid)?;
    }
    let _signature = fields.read_tlv().ok_or_else(invalid)?;
    let _issuer = fields.read_tlv().ok_or_else(invalid)?;
    let validity = fields
        .read_tlv()
        .filter(|tlv| tlv.0 == 0x30)
        .ok_or_else(invalid)?
        .1;
    let mut validity_reader = DerReader::new(validity);
    let (tag, content) = validity_reader.read_tlv().ok_or_else(invalid)?;
    let text = std::str::from_utf8(content).map_err(|_| invalid())?;
    parse_validity_time(tag, text).ok_or_else(invalid)
}

fn parse_validity_time(tag: u8, text: &str) -> Option<DateTime<Utc>> {
    let digits = text.strip_suffix('Z')?;
    let (year, rest) = if tag == 0x17 {
        // UTCTime YYMMDDHHMMSS (RFC 5280 pivot: <50 -> 20xx, else 19xx).
        let yy: i32 = digits.get(..2)?.parse().ok()?;
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
    } else if tag == 0x18 {
        let yyyy: i32 = digits.get(..4)?.parse().ok()?;
        (yyyy, &digits[4..])
    } else {
        return None;
    };
    if rest.len() < 10 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let month: u32 = rest.get(..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: u32 = rest.get(4..6)?.parse().ok()?;
    let minute: u32 = rest.get(6..8)?.parse().ok()?;
    let second: u32 = rest.get(8..10)?.parse().ok()?;
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveDateTime::new(date, chrono::NaiveTime::from_hms_opt(hour, minute, second)?);
    Some(DateTime::<Utc>::from_naive_utc_and_offset(time, Utc))
}

struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.buf.get(self.pos)?;
        self.pos += 1;
        let first_len = *self.buf.get(self.pos)?;
        self.pos += 1;
        let len = if first_len & 0x80 == 0 {
            usize::from(first_len)
        } else {
            let nbytes = usize::from(first_len & 0x7f);
            if nbytes == 0 || nbytes > 4 {
                return None;
            }
            let mut value = 0usize;
            for _ in 0..nbytes {
                value = (value << 8) | usize::from(*self.buf.get(self.pos)?);
                self.pos += 1;
            }
            value
        };
        let content = self.buf.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        Some((tag, content))
    }
}

/// Decodes the first PEM block in `pem` to DER bytes.
fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let begin = pem.find("-----BEGIN CERTIFICATE-----")?;
    let rest = &pem[begin + "-----BEGIN CERTIFICATE-----".len()..];
    let end = rest.find("-----END CERTIFICATE-----")?;
    let body: String = rest[..end].chars().filter(|c| !c.is_whitespace()).collect();
    base64_decode(&body)
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value_of(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    let padding = bytes.iter().rev().take_while(|b| **b == b'=').count();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        for (i, byte) in chunk.iter().enumerate() {
            vals[i] = if *byte == b'=' { 0 } else { value_of(*byte)? };
        }
        let triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(u8::try_from((triple >> 16) & 0xff).unwrap_or(0));
        out.push(u8::try_from((triple >> 8) & 0xff).unwrap_or(0));
        out.push(u8::try_from(triple & 0xff).unwrap_or(0));
    }
    for _ in 0..padding {
        out.pop();
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use super::*;
    use crate::TlsError;

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode()
    }

    #[test]
    fn generates_loads_and_reports_the_same_ca() {
        let dir = private_tempdir();
        assert!(ca_status(dir.path()).unwrap().is_none());

        let generated = generate_ca(dir.path(), false).unwrap();
        assert_eq!(generated.info().fingerprint.len(), 64);
        assert!(
            generated
                .info()
                .fingerprint
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        let duplicate = generate_ca(dir.path(), false).unwrap_err();
        assert!(matches!(duplicate, TlsError::AlreadyExists));

        let loaded = load_ca(dir.path()).unwrap();
        assert_eq!(loaded.info(), generated.info());
        assert_eq!(loaded.cert_der(), generated.cert_der());
        assert_eq!(
            ca_status(dir.path()).unwrap(),
            Some(generated.info().clone())
        );

        #[cfg(unix)]
        {
            assert_eq!(mode(&dir.path().join("ca/rustsec-ca.key")) & 0o777, 0o600);
            assert_eq!(mode(&dir.path().join("ca")) & 0o777, 0o700);
        }

        let pem = certificate_pem(&generated);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
    }

    #[test]
    fn replace_rotates_the_fingerprint() {
        let dir = private_tempdir();
        let first = generate_ca(dir.path(), false).unwrap();
        let second = generate_ca(dir.path(), true).unwrap();
        assert_ne!(first.info().fingerprint, second.info().fingerprint);
        assert_eq!(load_ca(dir.path()).unwrap().info(), second.info());
    }

    #[test]
    fn load_without_ca_is_not_generated() {
        let dir = private_tempdir();
        assert!(matches!(load_ca(dir.path()), Err(TlsError::NotGenerated)));
    }

    #[test]
    fn partial_ca_files_are_invalid_data() {
        let dir = private_tempdir();
        let _ = generate_ca(dir.path(), false).unwrap();
        fs::remove_file(dir.path().join("ca/rustsec-ca.key")).unwrap();
        assert!(matches!(load_ca(dir.path()), Err(TlsError::InvalidData(_))));
    }
}
