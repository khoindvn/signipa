use chrono::{DateTime, Utc};
use der::{Decode, Encode};
use plist::Value;
use sha1::{Digest, Sha1};
use std::fs;
use std::path::Path;
use std::time::Duration;
use x509_cert::Certificate;

const APPLE_WWDR_G3_DER: &[u8] = include_bytes!("../assets/apple_wwdr_g3.der");
const APPLE_WWDR_G6_DER: &[u8] = include_bytes!("../assets/apple_wwdr_g6.der");

#[derive(Debug, Clone)]
pub struct P12Info {
    pub common_name: String,
    pub org_unit: String,
    pub issuer_cn: String,
    pub expires_at: Option<String>,
    pub expires_display: Option<String>,
    pub days_left: Option<i64>,
    pub leaf_der: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MpInfo {
    pub team_name: String,
    pub team_identifiers: Vec<String>,
    pub device_count: usize,
    pub provisions_all: bool,
}

#[derive(Debug, Clone)]
pub struct OcspCheckResult {
    pub status: String,
    pub revoked: bool,
}

fn find_plist_slice(mp_bytes: &[u8]) -> Result<&[u8], String> {
    let start = mp_bytes
        .windows(6)
        .position(|w| w == b"<plist")
        .or_else(|| mp_bytes.windows(5).position(|w| w == b"<?xml"))
        .ok_or_else(|| "Không tìm thấy XML plist trong tệp .mobileprovision".to_string())?;
    let end_rel = mp_bytes[start..]
        .windows(8)
        .position(|w| w == b"</plist>")
        .ok_or_else(|| "Tệp .mobileprovision bị thiếu thẻ đóng </plist>".to_string())?;
    Ok(&mp_bytes[start..start + end_rel + 8])
}

pub fn extract_mobileprovision_entitlements_xml(mp_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let xml_slice = find_plist_slice(mp_bytes)?;
    let val = Value::from_reader_xml(std::io::Cursor::new(xml_slice))
        .map_err(|e| format!("Lỗi đọc plist .mobileprovision: {e}"))?;
    let dict = val
        .as_dictionary()
        .ok_or_else(|| "Dữ liệu .mobileprovision không hợp lệ".to_string())?;
    let ent = dict
        .get("Entitlements")
        .ok_or_else(|| "Không tìm thấy Entitlements trong .mobileprovision".to_string())?;
    let mut out = Vec::new();
    ent.to_writer_xml(&mut out)
        .map_err(|e| format!("Lỗi xuất Entitlements XML: {e}"))?;
    Ok(out)
}

pub fn parse_mobileprovision_file(path: &Path) -> Result<MpInfo, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("Không đọc được tệp .mobileprovision: {e}"))?;
    let xml_slice = find_plist_slice(&bytes)?;
    let val = Value::from_reader_xml(std::io::Cursor::new(xml_slice))
        .map_err(|e| format!("Lỗi phân tích .mobileprovision: {e}"))?;
    let dict = val
        .as_dictionary()
        .ok_or_else(|| "Dữ liệu .mobileprovision không hợp lệ".to_string())?;

    let team_name = dict
        .get("TeamName")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    let team_identifiers = dict
        .get("TeamIdentifier")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_string().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let device_count = dict
        .get("ProvisionedDevices")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let provisions_all = dict
        .get("ProvisionsAllDevices")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    Ok(MpInfo {
        team_name,
        team_identifiers,
        device_count,
        provisions_all,
    })
}

fn extract_rdn_attr(name: &x509_cert::name::Name, target_oid: &str) -> String {
    for rdn in &name.0 {
        for atv in rdn.0.iter() {
            if atv.oid.to_string() == target_oid {
                if let Ok(s) = std::str::from_utf8(atv.value.value()) {
                    return s.to_string();
                }
            }
        }
    }
    String::new()
}

pub fn load_p12_keystore(path: &Path, password: &str) -> Result<p12_keystore::KeyStore, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("Không đọc được tệp .p12: {e}"))?;
    if let Ok(ks) = p12_keystore::KeyStore::from_pkcs12(&bytes, password) {
        return Ok(ks);
    }

    // Fallback for modern OpenSSL 3 / SHA-256 MAC / PBES2 or legacy RC2-40 PKCS#12 files
    let tmp_dir = std::env::temp_dir().join(format!("signapps_p12_{}", uuid::Uuid::new_v4()));
    let _ = fs::create_dir_all(&tmp_dir);
    let pem_path = tmp_dir.join("bundle.pem");
    let legacy_p12_path = tmp_dir.join("legacy.p12");

    let run_extract = |use_legacy: bool| -> bool {
        let mut cmd = std::process::Command::new("openssl");
        cmd.arg("pkcs12")
            .arg("-in")
            .arg(path)
            .arg("-passin")
            .arg("env:SIGNAPPS_P12_PW")
            .arg("-nodes")
            .arg("-out")
            .arg(&pem_path)
            .env("SIGNAPPS_P12_PW", password);
        if use_legacy {
            cmd.arg("-legacy");
        }
        cmd.output().map(|o| o.status.success()).unwrap_or(false)
    };

    let extracted = run_extract(false) || run_extract(true);
    let res = if extracted {
        let exported = std::process::Command::new("openssl")
            .args([
                "pkcs12",
                "-export",
                "-in",
            ])
            .arg(&pem_path)
            .args([
                "-passout",
                "env:SIGNAPPS_P12_PW",
                "-keypbe",
                "PBE-SHA1-3DES",
                "-certpbe",
                "PBE-SHA1-3DES",
                "-macalg",
                "sha1",
                "-out",
            ])
            .arg(&legacy_p12_path)
            .env("SIGNAPPS_P12_PW", password)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if exported {
            match fs::read(&legacy_p12_path) {
                Ok(legacy_bytes) => p12_keystore::KeyStore::from_pkcs12(&legacy_bytes, password)
                    .map_err(|_| "Sai mật khẩu hoặc tệp .p12 không hợp lệ.".to_string()),
                Err(_) => Err("Sai mật khẩu hoặc tệp .p12 không hợp lệ.".to_string()),
            }
        } else {
            Err("Sai mật khẩu hoặc tệp .p12 không hợp lệ.".to_string())
        }
    } else {
        Err("Sai mật khẩu hoặc tệp .p12 không hợp lệ.".to_string())
    };

    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

pub fn parse_p12_file(path: &Path, password: &str) -> Result<P12Info, String> {
    let keystore = load_p12_keystore(path, password)?;

    for (_alias, entry) in keystore.entries() {
        if let p12_keystore::KeyStoreEntry::PrivateKeyChain(chain) = entry {
            let Some(leaf_raw) = chain.chain().first() else {
                continue;
            };
            let leaf_der = leaf_raw.as_der().to_vec();
            let cert = Certificate::from_der(&leaf_der)
                .map_err(|e| format!("Không thể đọc chứng chỉ X.509: {e}"))?;

            let common_name = extract_rdn_attr(&cert.tbs_certificate.subject, "2.5.4.3");
            let org_unit = extract_rdn_attr(&cert.tbs_certificate.subject, "2.5.4.11");
            let issuer_cn = extract_rdn_attr(&cert.tbs_certificate.issuer, "2.5.4.3");
            let not_after_sys = cert.tbs_certificate.validity.not_after.to_system_time();
            let dt: DateTime<Utc> = not_after_sys.into();
            let days_left = (dt - Utc::now()).num_days();
            let expires_display = dt.format("%d/%m/%Y").to_string();

            return Ok(P12Info {
                common_name,
                org_unit,
                issuer_cn,
                expires_at: Some(dt.to_rfc3339()),
                expires_display: Some(expires_display),
                days_left: Some(days_left),
                leaf_der,
            });
        }
    }

    Err("Không tìm thấy chứng chỉ hợp lệ trong tệp .p12.".to_string())
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn find_apple_ocsp_url(leaf_der: &[u8], issuer_cn: &str) -> String {
    let needle = b"http://ocsp.apple.com/";
    if let Some(pos) = leaf_der.windows(needle.len()).position(|w| w == needle) {
        let mut end = pos + needle.len();
        while end < leaf_der.len() {
            let b = leaf_der[end];
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'/' {
                end += 1;
            } else {
                break;
            }
        }
        if let Ok(s) = std::str::from_utf8(&leaf_der[pos..end]) {
            if s.len() > needle.len() {
                return s.to_string();
            }
        }
    }
    if issuer_cn.contains("G6") {
        "http://ocsp.apple.com/ocsp03-wwdrg601".to_string()
    } else {
        "http://ocsp.apple.com/ocsp03-wwdrg301".to_string()
    }
}

fn build_ocsp_request_der(leaf_der: &[u8], issuer_der: &[u8]) -> Option<Vec<u8>> {
    let leaf = Certificate::from_der(leaf_der).ok()?;
    let issuer = Certificate::from_der(issuer_der).ok()?;

    let issuer_name_der = issuer.tbs_certificate.subject.to_der().ok()?;
    let issuer_name_hash = Sha1::digest(&issuer_name_der);

    let issuer_key_bytes = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let issuer_key_hash = Sha1::digest(issuer_key_bytes);

    let serial_der = leaf.tbs_certificate.serial_number.to_der().ok()?;

    // SHA-1 AlgorithmIdentifier: SEQUENCE { OID 1.3.14.3.2.26, NULL }
    let sha1_alg_id = der_tlv(
        0x30,
        &[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00],
    );

    let mut cert_id_body = Vec::new();
    cert_id_body.extend_from_slice(&sha1_alg_id);
    cert_id_body.extend_from_slice(&der_tlv(0x04, &issuer_name_hash));
    cert_id_body.extend_from_slice(&der_tlv(0x04, &issuer_key_hash));
    cert_id_body.extend_from_slice(&serial_der);
    let cert_id = der_tlv(0x30, &cert_id_body);

    let request = der_tlv(0x30, &cert_id);
    let request_list = der_tlv(0x30, &request);
    let tbs_request = der_tlv(0x30, &request_list);
    Some(der_tlv(0x30, &tbs_request))
}

fn parse_ocsp_response_status(resp: &[u8], serial_der: &[u8]) -> OcspCheckResult {
    // Locate serial_der inside SingleResponse.certID, then read the immediately following CertStatus tag:
    // [0] IMPLICIT NULL => 0x80 0x00 (good)
    // [1] IMPLICIT RevokedInfo => 0xA1 ... (revoked)
    // [2] IMPLICIT UnknownInfo => 0x82 0x00 (unknown)
    if let Some(pos) = resp.windows(serial_der.len()).rposition(|w| w == serial_der) {
        let after = pos + serial_der.len();
        if after + 1 < resp.len() {
            match resp[after] {
                0x80 => {
                    return OcspCheckResult {
                        status: "good".to_string(),
                        revoked: false,
                    };
                }
                0xa1 => {
                    return OcspCheckResult {
                        status: "revoked".to_string(),
                        revoked: true,
                    };
                }
                0x82 => {
                    return OcspCheckResult {
                        status: "unknown".to_string(),
                        revoked: false,
                    };
                }
                _ => {}
            }
        }
    }
    OcspCheckResult {
        status: "unknown".to_string(),
        revoked: false,
    }
}

fn extract_ascii_url(bytes: &[u8], prefixes: &[&[u8]]) -> Option<String> {
    for needle in prefixes {
        if let Some(pos) = bytes.windows(needle.len()).position(|w| w == *needle) {
            let mut end = pos + needle.len();
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'/' {
                    end += 1;
                } else {
                    break;
                }
            }
            if let Ok(s) = std::str::from_utf8(&bytes[pos..end]) {
                if s.len() > needle.len() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_ca_issuers_url(leaf_der: &[u8]) -> Option<String> {
    extract_ascii_url(
        leaf_der,
        &[b"http://certs.apple.com/", b"https://certs.apple.com/"],
    )
}

fn wwdr_cache_path(url: &str) -> std::path::PathBuf {
    let safe_name: String = url
        .rsplit('/')
        .next()
        .unwrap_or("wwdr.cer")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    let file_name = if safe_name.is_empty() {
        "wwdr.cer".to_string()
    } else {
        safe_name
    };
    std::env::temp_dir().join("signapps-wwdr").join(file_name)
}

fn fallback_embedded_wwdr(issuer_cn: &str) -> Vec<u8> {
    if issuer_cn.contains("G6") {
        APPLE_WWDR_G6_DER.to_vec()
    } else {
        APPLE_WWDR_G3_DER.to_vec()
    }
}

pub async fn resolve_wwdr_der_async(
    http: &reqwest::Client,
    leaf_der: &[u8],
    issuer_cn: &str,
) -> Vec<u8> {
    if let Some(url) = extract_ca_issuers_url(leaf_der) {
        let lower = url.to_ascii_lowercase();
        if lower.ends_with("/wwdrg6.der") || lower.ends_with("/wwdrg6.cer") {
            return APPLE_WWDR_G6_DER.to_vec();
        }
        if lower.ends_with("/wwdrg3.der") || lower.ends_with("/wwdrg3.cer") {
            return APPLE_WWDR_G3_DER.to_vec();
        }

        let cache_path = wwdr_cache_path(&url);
        if let Ok(cached) = fs::read(&cache_path) {
            if Certificate::from_der(&cached).is_ok() {
                return cached;
            }
        }

        if let Ok(resp) = http.get(&url).timeout(Duration::from_secs(8)).send().await {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes().await {
                    if Certificate::from_der(&bytes).is_ok() {
                        if let Some(parent) = cache_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        let _ = fs::write(&cache_path, &bytes);
                        return bytes.to_vec();
                    }
                }
            }
        }
    }

    fallback_embedded_wwdr(issuer_cn)
}

pub fn resolve_wwdr_der_blocking(leaf_der: &[u8], issuer_cn: &str) -> Vec<u8> {
    if let Some(url) = extract_ca_issuers_url(leaf_der) {
        let lower = url.to_ascii_lowercase();
        if lower.ends_with("/wwdrg6.der") || lower.ends_with("/wwdrg6.cer") {
            return APPLE_WWDR_G6_DER.to_vec();
        }
        if lower.ends_with("/wwdrg3.der") || lower.ends_with("/wwdrg3.cer") {
            return APPLE_WWDR_G3_DER.to_vec();
        }

        let cache_path = wwdr_cache_path(&url);
        if let Ok(cached) = fs::read(&cache_path) {
            if Certificate::from_der(&cached).is_ok() {
                return cached;
            }
        }

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if let Ok(client) = reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
            {
                return handle.block_on(resolve_wwdr_der_async(&client, leaf_der, issuer_cn));
            }
        }
    }

    fallback_embedded_wwdr(issuer_cn)
}

pub async fn check_apple_ocsp(
    http: &reqwest::Client,
    leaf_der: &[u8],
    issuer_cn: &str,
) -> OcspCheckResult {
    if leaf_der.is_empty() {
        return OcspCheckResult {
            status: "unknown".to_string(),
            revoked: false,
        };
    }

    let ocsp_url = find_apple_ocsp_url(leaf_der, issuer_cn);
    let primary_wwdr = resolve_wwdr_der_async(http, leaf_der, issuer_cn).await;
    let mut issuer_candidates: Vec<Vec<u8>> = vec![primary_wwdr];
    if issuer_cn.contains("G6") || ocsp_url.contains("g6") {
        issuer_candidates.push(APPLE_WWDR_G6_DER.to_vec());
        issuer_candidates.push(APPLE_WWDR_G3_DER.to_vec());
    } else {
        issuer_candidates.push(APPLE_WWDR_G3_DER.to_vec());
        issuer_candidates.push(APPLE_WWDR_G6_DER.to_vec());
    }

    let Ok(leaf) = Certificate::from_der(leaf_der) else {
        return OcspCheckResult {
            status: "unknown".to_string(),
            revoked: false,
        };
    };
    let Ok(serial_der) = leaf.tbs_certificate.serial_number.to_der() else {
        return OcspCheckResult {
            status: "unknown".to_string(),
            revoked: false,
        };
    };

    for issuer_der in issuer_candidates {
        let Some(req_der) = build_ocsp_request_der(leaf_der, &issuer_der) else {
            continue;
        };
        let Ok(resp) = http
            .post(&ocsp_url)
            .timeout(Duration::from_secs(8))
            .header("Content-Type", "application/ocsp-request")
            .header("Accept", "application/ocsp-response")
            .body(req_der)
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(bytes) = resp.bytes().await else {
            continue;
        };
        let parsed = parse_ocsp_response_status(&bytes, &serial_der);
        if parsed.status != "unknown" {
            return parsed;
        }
    }

    OcspCheckResult {
        status: "unknown".to_string(),
        revoked: false,
    }
}
