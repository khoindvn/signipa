mod archive;
mod cert;
mod macho;
mod signing;

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path as AxumPath, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json, Redirect, Response},
    routing::{get, post},
    Router,
};
use qrcode::{render::svg, QrCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use tokio_util::io::ReaderStream;
use tower_http::{cors::CorsLayer, services::ServeDir};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AppMeta {
    id: &'static str,
    name: &'static str,
    version: &'static str,
    bundle_id: &'static str,
    file: &'static str,
    icon: &'static str,
    inject_signing_assets: bool,
}

const ALLOWED_APPS: &[AppMeta] = &[
    AppMeta {
        id: "esign2",
        name: "ESign",
        version: "5.0.2",
        bundle_id: "p3.xyz.yyyue.esign",
        file: "esign2.ipa",
        icon: "/icons/esign2.png",
        inject_signing_assets: true,
    },
    AppMeta {
        id: "feather",
        name: "Feather",
        version: "2.9.0",
        bundle_id: "thewonderofyou.Feather",
        file: "feather.ipa",
        icon: "/icons/feather.png",
        inject_signing_assets: false,
    },
    AppMeta {
        id: "gbox",
        name: "GBox",
        version: "6.0.2",
        bundle_id: "com.ncs.gbox",
        file: "gbox.ipa",
        icon: "/icons/gbox.png",
        inject_signing_assets: false,
    },
    AppMeta {
        id: "ksign",
        name: "Ksign",
        version: "1.6",
        bundle_id: "nya.asami.ksign",
        file: "Ksign.ipa",
        icon: "/icons/ksign.png",
        inject_signing_assets: true,
    },
    AppMeta {
        id: "lcsign",
        name: "LCSign",
        version: "1.4",
        bundle_id: "com.huami.LoadController",
        file: "LCSign.ipa",
        icon: "/icons/lcsign.png",
        inject_signing_assets: false,
    },
    AppMeta {
        id: "scarlet",
        name: "Scarlet",
        version: "1.0",
        bundle_id: "com.DebianArch.ScarletPersonalXYZZZ",
        file: "scarlet.ipa",
        icon: "/icons/scarlet.png",
        inject_signing_assets: false,
    },
];

#[derive(Clone)]
struct AppState {
    http: reqwest::Client,
    ipas_dir: PathBuf,
    certs_dir: PathBuf,
    signed_dir: PathBuf,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppListItem {
    id: &'static str,
    name: &'static str,
    version: &'static str,
    bundle_id: &'static str,
    icon: &'static str,
    inject_signing_assets: bool,
    size_bytes: u64,
    size_label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoadCertReq {
    id: String,
    download_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignReq {
    app_id: String,
    cert_token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedMeta {
    id: String,
    app_id: String,
    app_name: String,
    bundle_id: String,
    version: String,
    icon: String,
    size_bytes: u64,
}

fn env_api_key() -> Option<String> {
    let raw = std::env::var("MUACERT_API_KEY")
        .ok()
        .or_else(|| std::env::var("MUACERT_TOKEN").ok())?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("Bearer ") {
        Some(trimmed)
    } else {
        Some(format!("Bearer {trimmed}"))
    }
}

fn resolve_auth_header(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()) {
        let t = v.trim();
        if !t.is_empty() && t != "Bearer" && t != "Bearer null" {
            return Some(if t.starts_with("Bearer ") {
                t.to_string()
            } else {
                format!("Bearer {t}")
            });
        }
    }
    env_api_key()
}

fn resolve_origin(headers: &HeaderMap) -> String {
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost:10000")
        .split(',')
        .next()
        .unwrap_or("localhost:10000")
        .trim();

    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim())
        .unwrap_or_else(|| {
            if host.starts_with("localhost") || host.starts_with("127.0.0.1") {
                "http"
            } else {
                "https"
            }
        });

    format!("{proto}://{host}")
}

fn is_valid_id(id: &str) -> bool {
    let len = id.len();
    (4..=64).contains(&len)
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn cleanup_old_dirs(base: &Path, max_age: Duration, max_keep: usize) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    let now = SystemTime::now();
    let mut dirs: Vec<(SystemTime, PathBuf)> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let mtime = e
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if let Ok(age) = now.duration_since(mtime) {
            if age > max_age {
                let _ = fs::remove_dir_all(&p);
                continue;
            }
        }
        dirs.push((mtime, p));
    }
    if dirs.len() > max_keep {
        dirs.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, p) in dirs.into_iter().skip(max_keep) {
            let _ = fs::remove_dir_all(p);
        }
    }
}

fn find_file_with_ext(dir: &Path, ext: &str) -> Option<PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case(ext))
                .unwrap_or(false)
            {
                return Some(p);
            }
        }
    }
    None
}

fn find_cert_password(dir: &Path) -> Option<String> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                let lower = name.to_ascii_lowercase();
                if lower == "cert.txt" || lower == "password.txt" || lower == "pass.txt" {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        let t = txt.trim().to_string();
                        if !t.is_empty() {
                            return Some(t);
                        }
                    }
                }
            }
        }
    }
    None
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({
            "success": false,
            "error": msg
        })),
    )
        .into_response()
}

fn compute_revocation_status(ocsp_revoked: bool, ocsp_status: &str, days_left: Option<i64>) -> &'static str {
    if ocsp_revoked {
        "revoked"
    } else if days_left.map(|d| d < 0).unwrap_or(false) {
        "expired"
    } else if ocsp_status == "good" {
        "good"
    } else {
        "unknown"
    }
}

async fn api_health() -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "apps": ALLOWED_APPS.len(),
        "hasApiKey": env_api_key().is_some(),
    }))
}

async fn api_apps(State(state): State<AppState>) -> impl IntoResponse {
    let items: Vec<AppListItem> = ALLOWED_APPS
        .iter()
        .map(|app| {
            let path = state.ipas_dir.join(app.file);
            let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let size_mb = (size_bytes as f64) / (1024.0 * 1024.0);
            AppListItem {
                id: app.id,
                name: app.name,
                version: app.version,
                bundle_id: app.bundle_id,
                icon: app.icon,
                inject_signing_assets: app.inject_signing_assets,
                size_bytes,
                size_label: format!("{size_mb:.1} MB"),
            }
        })
        .collect();
    Json(json!({ "success": true, "apps": items }))
}

#[derive(Debug, Deserialize)]
struct UdidReturnQuery {
    #[serde(rename = "return")]
    return_to: Option<String>,
}

fn sanitize_return_origin(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().trim_end_matches('/');
    if s.is_empty() || s.len() > 200 {
        return None;
    }
    if !(s.starts_with("https://") || s.starts_with("http://localhost")) {
        return None;
    }
    if s.chars().any(|c| c.is_whitespace() || c == '?' || c == '#' || c == '"' || c == '\'') {
        return None;
    }
    Some(s.to_string())
}

fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn api_udid_mobileconfig(
    headers: HeaderMap,
    Query(q): Query<UdidReturnQuery>,
) -> impl IntoResponse {
    let origin = resolve_origin(&headers);
    let callback_url = match sanitize_return_origin(q.return_to.as_deref()) {
        Some(ret) => format!(
            "{origin}/api/udid-callback?return={}",
            urlencoding_simple(&ret)
        ),
        None => format!("{origin}/api/udid-callback"),
    };
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <dict>
    <key>URL</key>
    <string>{}</string>
    <key>DeviceAttributes</key>
    <array>
      <string>UDID</string>
      <string>DEVICE_NAME</string>
      <string>VERSION</string>
      <string>PRODUCT</string>
    </array>
  </dict>
  <key>PayloadOrganization</key>
  <string>SignApps Studio</string>
  <key>PayloadDisplayName</key>
  <string>Lấy UDID Thiết Bị iOS</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadUUID</key>
  <string>9CF42BE2-824E-452E-B812-5200AC59B2C0</string>
  <key>PayloadIdentifier</key>
  <string>com.signapps.udid-service</string>
  <key>PayloadDescription</key>
  <string>Cấu hình hỗ trợ đọc mã UDID tự động để nạp chứng chỉ ký IPA</string>
  <key>PayloadType</key>
  <string>Profile Service</string>
</dict>
</plist>"#,
        xml_escape(&callback_url)
    );

    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/x-apple-aspen-config; charset=utf-8",
            ),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"get-udid.mobileconfig\"",
            ),
        ],
        xml,
    )
}

async fn api_udid_callback(
    headers: HeaderMap,
    Query(q): Query<UdidReturnQuery>,
    body: axum::body::Bytes,
) -> Response {
    let origin = sanitize_return_origin(q.return_to.as_deref())
        .unwrap_or_else(|| resolve_origin(&headers));
    let text = String::from_utf8_lossy(&body);
    let udid = extract_udid_from_plist(&text).unwrap_or_default();
    if udid.is_empty() {
        return Redirect::to(&format!("{origin}/?error=udid_failed")).into_response();
    }
    let encoded: String = udid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    (
        StatusCode::MOVED_PERMANENTLY,
        [(header::LOCATION, format!("{origin}/?udid={encoded}"))],
    )
        .into_response()
}

fn extract_udid_from_plist(xml: &str) -> Option<String> {
    let key_idx = xml.find("<key>UDID</key>")?;
    let after = &xml[key_idx + "<key>UDID</key>".len()..];
    let s_start = after.find("<string>")? + "<string>".len();
    let s_end = after[s_start..].find("</string>")?;
    let val = after[s_start..s_start + s_end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

async fn api_lookup_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(udid): AxumPath<String>,
) -> Response {
    let clean_udid = udid.trim();
    if !is_valid_id(clean_udid) {
        return json_err(StatusCode::BAD_REQUEST, "Mã UDID không hợp lệ.");
    }
    let Some(auth) = resolve_auth_header(&headers) else {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "Chưa cấu hình khóa kết nối máy chủ tra cứu.",
        );
    };

    let target = format!("https://muacert.com/openapi/v1/certificate/{clean_udid}");
    let resp = match state
        .http
        .get(&target)
        .header(header::AUTHORIZATION, auth)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return json_err(StatusCode::BAD_GATEWAY, "Lỗi kết nối máy chủ tra cứu chứng chỉ."),
    };

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    let parsed: Value = match serde_json::from_str(&body_text) {
        Ok(v) => v,
        Err(_) => {
            return json_err(
                StatusCode::BAD_GATEWAY,
                &format!("Máy chủ tra cứu phản hồi mã HTTP {}.", status.as_u16()),
            )
        }
    };

    if !status.is_success() || parsed.get("code").and_then(|v| v.as_i64()) != Some(0) {
        let msg = parsed
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Không tìm thấy chứng chỉ cho UDID này.");
        return json_err(
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_REQUEST),
            msg,
        );
    }

    let data = parsed.get("data").cloned().unwrap_or(Value::Null);
    let certificates = if let Some(arr) = data.get("certificates").and_then(|v| v.as_array()) {
        arr.clone()
    } else if data.is_object() && data.get("id").is_some() {
        vec![data]
    } else {
        vec![]
    };

    Json(json!({
        "success": true,
        "udid": clean_udid,
        "certificates": certificates
    }))
    .into_response()
}

async fn api_load_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoadCertReq>,
) -> Response {
    let device_id = req.id.trim().to_string();
    if !is_valid_id(&device_id) {
        return json_err(StatusCode::BAD_REQUEST, "Mã thiết bị không hợp lệ.");
    }
    let Some(auth) = resolve_auth_header(&headers) else {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "Chưa cấu hình khóa kết nối máy chủ tra cứu.",
        );
    };

    let provision_url = format!("https://muacert.com/openapi/v1/devices/{device_id}/provision");
    let mut zip_bytes: Option<Vec<u8>> = None;

    if let Ok(res) = state
        .http
        .get(&provision_url)
        .header(header::AUTHORIZATION, &auth)
        .header(header::ACCEPT, "application/zip, application/octet-stream, */*")
        .send()
        .await
    {
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if res.status().is_success() && !ct.contains("application/json") && !ct.contains("text/html")
        {
            if let Ok(bytes) = res.bytes().await {
                if bytes.starts_with(b"PK") {
                    zip_bytes = Some(bytes.to_vec());
                }
            }
        }
    }

    if zip_bytes.is_none() {
        if let Some(dl_url) = req.download_url.as_deref() {
            if let Ok(parsed_url) = reqwest::Url::parse(dl_url) {
                if parsed_url.scheme() == "https" && parsed_url.host_str() == Some("muacert.com") {
                    if let Ok(res) = state
                        .http
                        .get(parsed_url)
                        .header(header::ACCEPT, "application/zip, application/octet-stream, */*")
                        .send()
                        .await
                    {
                        if res.status().is_success() {
                            if let Ok(bytes) = res.bytes().await {
                                if bytes.starts_with(b"PK") {
                                    zip_bytes = Some(bytes.to_vec());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let Some(zip_data) = zip_bytes else {
        return json_err(
            StatusCode::BAD_GATEWAY,
            "Không thể tải gói chứng chỉ (.zip) cho thiết bị này.",
        );
    };

    cleanup_old_dirs(&state.certs_dir, Duration::from_secs(20 * 60), 20);

    let cert_token = uuid::Uuid::new_v4().simple().to_string();
    let cert_dir = state.certs_dir.join(&cert_token);
    if let Err(e) = fs::create_dir_all(&cert_dir) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi tạo thư mục tạm: {e}"));
    }

    let zip_path = cert_dir.join("certificate.zip");
    if let Err(e) = fs::write(&zip_path, &zip_data) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi lưu certificate.zip: {e}"));
    }

    let unpacked_dir = cert_dir.join("unpacked");
    if let Err(e) = archive::extract_zip(&zip_path, &unpacked_dir) {
        let _ = fs::remove_dir_all(&cert_dir);
        return json_err(StatusCode::BAD_REQUEST, &format!("Tệp ZIP chứng chỉ lỗi: {e}"));
    }

    let Some(p12_path) = find_file_with_ext(&unpacked_dir, "p12") else {
        let _ = fs::remove_dir_all(&cert_dir);
        return json_err(StatusCode::BAD_REQUEST, "Không tìm thấy tệp .p12 trong gói chứng chỉ.");
    };
    let Some(mp_path) = find_file_with_ext(&unpacked_dir, "mobileprovision") else {
        let _ = fs::remove_dir_all(&cert_dir);
        return json_err(
            StatusCode::BAD_REQUEST,
            "Không tìm thấy tệp .mobileprovision trong gói chứng chỉ.",
        );
    };

    let password = find_cert_password(&unpacked_dir).unwrap_or_else(|| "1".to_string());
    let p12_info = match cert::parse_p12_file(&p12_path, &password) {
        Ok(info) => info,
        Err(e) => {
            let _ = fs::remove_dir_all(&cert_dir);
            return json_err(StatusCode::BAD_REQUEST, &e);
        }
    };
    let mp_info = cert::parse_mobileprovision_file(&mp_path).ok();

    let meta_json = json!({
        "p12Path": p12_path.to_string_lossy(),
        "mpPath": mp_path.to_string_lossy(),
        "password": password,
    });
    let _ = fs::write(
        cert_dir.join("meta.json"),
        serde_json::to_vec(&meta_json).unwrap_or_default(),
    );

    let ocsp = cert::check_apple_ocsp(&state.http, &p12_info.leaf_der, &p12_info.issuer_cn).await;
    let revocation_status =
        compute_revocation_status(ocsp.revoked, &ocsp.status, p12_info.days_left);

    let team_id = if !p12_info.org_unit.is_empty() {
        p12_info.org_unit.clone()
    } else {
        mp_info
            .as_ref()
            .and_then(|m| m.team_identifiers.first().cloned())
            .unwrap_or_default()
    };

    Json(json!({
        "success": true,
        "certToken": cert_token,
        "downloadZipUrl": format!("/api/certificate/zip/{cert_token}"),
        "cert": {
            "commonName": p12_info.common_name,
            "teamName": mp_info.as_ref().map(|m| m.team_name.as_str()).unwrap_or(""),
            "teamId": team_id,
            "expiresAt": p12_info.expires_at,
            "expiresDisplay": p12_info.expires_display,
            "daysLeft": p12_info.days_left,
            "deviceCount": mp_info.as_ref().map(|m| m.device_count).unwrap_or(0),
            "provisionsAll": mp_info.as_ref().map(|m| m.provisions_all).unwrap_or(false),
            "revocationStatus": revocation_status,
            "revoked": ocsp.revoked,
        }
    }))
    .into_response()
}

async fn api_upload_certificate(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Response {
    cleanup_old_dirs(&state.certs_dir, Duration::from_secs(20 * 60), 20);

    let cert_token = uuid::Uuid::new_v4().simple().to_string();
    let cert_dir = state.certs_dir.join(&cert_token);
    let unpacked_dir = cert_dir.join("unpacked");
    if let Err(e) = fs::create_dir_all(&unpacked_dir) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi tạo thư mục tạm: {e}"));
    }

    let mut password_input: Option<String> = None;
    let mut uploaded_zip: Option<Vec<u8>> = None;
    let mut uploaded_p12: Option<Vec<u8>> = None;
    let mut uploaded_mp: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        let file_name = field.file_name().unwrap_or("").to_string();
        if name == "password" {
            if let Ok(txt) = field.text().await {
                password_input = Some(txt);
            }
            continue;
        }
        let Ok(bytes) = field.bytes().await else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".zip") || bytes.starts_with(b"PK") {
            uploaded_zip = Some(bytes.to_vec());
        } else if lower.ends_with(".p12") {
            uploaded_p12 = Some(bytes.to_vec());
        } else if lower.ends_with(".mobileprovision") {
            uploaded_mp = Some(bytes.to_vec());
        } else if lower == "cert.txt" || lower == "password.txt" {
            if let Ok(txt) = String::from_utf8(bytes.to_vec()) {
                let t = txt.trim().to_string();
                if !t.is_empty() && password_input.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    password_input = Some(t);
                }
            }
        }
    }

    let zip_path = cert_dir.join("certificate.zip");
    if let Some(zip_bytes) = uploaded_zip {
        if let Err(e) = fs::write(&zip_path, &zip_bytes) {
            let _ = fs::remove_dir_all(&cert_dir);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi lưu tệp ZIP: {e}"));
        }
        if let Err(e) = archive::extract_zip(&zip_path, &unpacked_dir) {
            let _ = fs::remove_dir_all(&cert_dir);
            return json_err(StatusCode::BAD_REQUEST, &format!("Tệp ZIP chứng chỉ không hợp lệ: {e}"));
        }
    } else if let (Some(p12_bytes), Some(mp_bytes)) = (uploaded_p12, uploaded_mp) {
        if fs::write(unpacked_dir.join("cert.p12"), &p12_bytes).is_err()
            || fs::write(unpacked_dir.join("cert.mobileprovision"), &mp_bytes).is_err()
        {
            let _ = fs::remove_dir_all(&cert_dir);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Lỗi lưu tệp chứng chỉ.");
        }
        let pw_txt = password_input.as_deref().unwrap_or("1").trim();
        let _ = fs::write(
            unpacked_dir.join("cert.txt"),
            if pw_txt.is_empty() { "1" } else { pw_txt },
        );
        let _ = archive::repack_zip(&unpacked_dir, &zip_path, 1);
    } else {
        let _ = fs::remove_dir_all(&cert_dir);
        return json_err(
            StatusCode::BAD_REQUEST,
            "Vui lòng chọn 1 tệp .zip chứng chỉ hoặc chọn đủ cả .p12 và .mobileprovision.",
        );
    }

    let Some(p12_path) = find_file_with_ext(&unpacked_dir, "p12") else {
        let _ = fs::remove_dir_all(&cert_dir);
        return json_err(StatusCode::BAD_REQUEST, "Không tìm thấy tệp .p12 trong chứng chỉ.");
    };
    let Some(mp_path) = find_file_with_ext(&unpacked_dir, "mobileprovision") else {
        let _ = fs::remove_dir_all(&cert_dir);
        return json_err(
            StatusCode::BAD_REQUEST,
            "Không tìm thấy tệp .mobileprovision trong chứng chỉ.",
        );
    };

    let user_pw = password_input.unwrap_or_default().trim().to_string();
    let detected_pw = find_cert_password(&unpacked_dir);
    let password = if !user_pw.is_empty() && user_pw != "1" {
        user_pw
    } else if let Some(dp) = detected_pw {
        dp
    } else if !user_pw.is_empty() {
        user_pw
    } else {
        "1".to_string()
    };

    let p12_info = match cert::parse_p12_file(&p12_path, &password) {
        Ok(info) => info,
        Err(e) => {
            let _ = fs::remove_dir_all(&cert_dir);
            return json_err(StatusCode::BAD_REQUEST, &e);
        }
    };
    let mp_info = cert::parse_mobileprovision_file(&mp_path).ok();

    let meta_json = json!({
        "p12Path": p12_path.to_string_lossy(),
        "mpPath": mp_path.to_string_lossy(),
        "password": password,
    });
    let _ = fs::write(
        cert_dir.join("meta.json"),
        serde_json::to_vec(&meta_json).unwrap_or_default(),
    );

    let ocsp = cert::check_apple_ocsp(&state.http, &p12_info.leaf_der, &p12_info.issuer_cn).await;
    let revocation_status =
        compute_revocation_status(ocsp.revoked, &ocsp.status, p12_info.days_left);

    let team_id = if !p12_info.org_unit.is_empty() {
        p12_info.org_unit.clone()
    } else {
        mp_info
            .as_ref()
            .and_then(|m| m.team_identifiers.first().cloned())
            .unwrap_or_default()
    };

    Json(json!({
        "success": true,
        "certToken": cert_token,
        "downloadZipUrl": format!("/api/certificate/zip/{cert_token}"),
        "cert": {
            "commonName": p12_info.common_name,
            "teamName": mp_info.as_ref().map(|m| m.team_name.as_str()).unwrap_or(""),
            "teamId": team_id,
            "expiresAt": p12_info.expires_at,
            "expiresDisplay": p12_info.expires_display,
            "daysLeft": p12_info.days_left,
            "deviceCount": mp_info.as_ref().map(|m| m.device_count).unwrap_or(0),
            "provisionsAll": mp_info.as_ref().map(|m| m.provisions_all).unwrap_or(false),
            "revocationStatus": revocation_status,
            "revoked": ocsp.revoked,
        }
    }))
    .into_response()
}

async fn api_download_cert_zip(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    if !is_valid_id(&token) {
        return json_err(StatusCode::BAD_REQUEST, "Mã phiên chứng chỉ không hợp lệ.");
    }
    let zip_path = state.certs_dir.join(&token).join("certificate.zip");
    let Ok(file) = tokio::fs::File::open(&zip_path).await else {
        return json_err(StatusCode::NOT_FOUND, "Tệp chứng chỉ đã hết hạn, vui lòng nạp lại.");
    };
    let stream = ReaderStream::new(file);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"certificate.zip\"",
        )
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn api_sign(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SignReq>,
) -> Response {
    let Some(app) = ALLOWED_APPS.iter().find(|a| a.id == req.app_id.trim()) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Ứng dụng không nằm trong danh sách IPA được hỗ trợ.",
        );
    };
    if !is_valid_id(req.cert_token.trim()) {
        return json_err(StatusCode::BAD_REQUEST, "Chưa nạp chứng chỉ hợp lệ.");
    }

    let cert_meta_path = state
        .certs_dir
        .join(req.cert_token.trim())
        .join("meta.json");
    let Ok(meta_bytes) = fs::read(&cert_meta_path) else {
        return json_err(
            StatusCode::NOT_FOUND,
            "Phiên chứng chỉ đã hết hạn, vui lòng nạp lại chứng chỉ.",
        );
    };
    let Ok(meta_val) = serde_json::from_slice::<Value>(&meta_bytes) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Thông tin chứng chỉ bị lỗi.");
    };

    let p12_path = meta_val
        .get("p12Path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mp_path = meta_val
        .get("mpPath")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let password = meta_val
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("1")
        .to_string();

    let source_ipa = state.ipas_dir.join(app.file);
    if !source_ipa.is_file() {
        return json_err(StatusCode::NOT_FOUND, "Không tìm thấy tệp IPA gốc trên máy chủ.");
    }

    cleanup_old_dirs(&state.signed_dir, Duration::from_secs(30 * 60), 8);

    let sign_id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
    let out_dir = state.signed_dir.join(&sign_id);
    if let Err(e) = fs::create_dir_all(&out_dir) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi tạo thư mục ký: {e}"));
    }
    let out_ipa = out_dir.join("app.ipa");

    let opts = signing::SignOptions {
        ipa_path: source_ipa.to_string_lossy().to_string(),
        output_ipa_path: out_ipa.to_string_lossy().to_string(),
        p12_path,
        p12_password: password,
        mobileprovision_path: mp_path,
        app_name: String::new(),
        bundle_id: String::new(),
        version: String::new(),
        inject_signing_assets: app.inject_signing_assets,
        zip_level: 1,
    };

    let sign_res = tokio::task::spawn_blocking(move || signing::sign_ipa(&opts)).await;
    let result = match sign_res {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let _ = fs::remove_dir_all(&out_dir);
            return json_err(StatusCode::BAD_REQUEST, &format!("Ký IPA thất bại: {e}"));
        }
        Err(_) => {
            let _ = fs::remove_dir_all(&out_dir);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Lỗi hệ thống khi xử lý ký IPA.");
        }
    };

    let meta = SignedMeta {
        id: sign_id.clone(),
        app_id: app.id.to_string(),
        app_name: result.final_app_name.clone(),
        bundle_id: result.final_bundle_id.clone(),
        version: result.final_version.clone(),
        icon: app.icon.to_string(),
        size_bytes: result.output_bytes,
    };
    let _ = fs::write(
        out_dir.join("meta.json"),
        serde_json::to_vec(&meta).unwrap_or_default(),
    );

    let origin = resolve_origin(&headers);
    let manifest_url = format!("{origin}/signed/{sign_id}/manifest.plist");
    let download_url = format!("{origin}/signed/{sign_id}/app.ipa");
    let install_url = format!("itms-services://?action=download-manifest&url={manifest_url}");
    let short_url = format!("{origin}/install?id={sign_id}");

    let qr_svg = QrCode::new(short_url.as_bytes())
        .map(|code| {
            code.render::<svg::Color>()
                .min_dimensions(180, 180)
                .dark_color(svg::Color("#1c1c1e"))
                .light_color(svg::Color("#f2f2f7"))
                .build()
        })
        .unwrap_or_default();

    Json(json!({
        "success": true,
        "id": sign_id,
        "appName": meta.app_name,
        "bundleId": meta.bundle_id,
        "version": meta.version,
        "sizeBytes": meta.size_bytes,
        "installUrl": install_url,
        "manifestUrl": manifest_url,
        "downloadUrl": download_url,
        "shortUrl": short_url,
        "qrSvg": qr_svg,
    }))
    .into_response()
}

async fn signed_manifest(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_valid_id(&id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let meta_path = state.signed_dir.join(&id).join("meta.json");
    let Ok(bytes) = fs::read(&meta_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(meta) = serde_json::from_slice::<SignedMeta>(&bytes) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let origin = resolve_origin(&headers);
    let ipa_url = format!("{origin}/signed/{id}/app.ipa");
    let icon_url = format!("{origin}{}", meta.icon);

    let plist_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key>
          <string>software-package</string>
          <key>url</key>
          <string>{}</string>
        </dict>
        <dict>
          <key>kind</key>
          <string>display-image</string>
          <key>url</key>
          <string>{}</string>
        </dict>
        <dict>
          <key>kind</key>
          <string>full-size-image</string>
          <key>url</key>
          <string>{}</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key>
        <string>{}</string>
        <key>bundle-version</key>
        <string>{}</string>
        <key>kind</key>
        <string>software</string>
        <key>title</key>
        <string>{}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>"#,
        xml_escape(&ipa_url),
        xml_escape(&icon_url),
        xml_escape(&icon_url),
        xml_escape(&meta.bundle_id),
        xml_escape(&meta.version),
        xml_escape(&meta.app_name),
    );

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        plist_xml,
    )
        .into_response()
}

async fn signed_ipa(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_valid_id(&id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let ipa_path = state.signed_dir.join(&id).join("app.ipa");
    let Ok(file) = tokio::fs::File::open(&ipa_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let stream = ReaderStream::new(file);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"signed-{id}.ipa\""),
        )
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Deserialize)]
struct InstallQuery {
    id: Option<String>,
}

async fn install_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<InstallQuery>,
) -> Response {
    let Some(id) = q.id.as_deref().map(str::trim).filter(|s| is_valid_id(s)) else {
        return Redirect::to("/").into_response();
    };
    let meta_path = state.signed_dir.join(id).join("meta.json");
    let Ok(bytes) = fs::read(&meta_path) else {
        return Redirect::to("/?error=expired").into_response();
    };
    let Ok(meta) = serde_json::from_slice::<SignedMeta>(&bytes) else {
        return Redirect::to("/").into_response();
    };

    let origin = resolve_origin(&headers);
    let manifest_url = format!("{origin}/signed/{id}/manifest.plist");
    let itms_url = format!("itms-services://?action=download-manifest&url={manifest_url}");

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Cài đặt {} — SignApps</title>
  <link rel="stylesheet" href="/css/tokens.css">
  <link rel="stylesheet" href="/css/base.css">
  <link rel="stylesheet" href="/css/style.css">
  <script>
    window.addEventListener("load", function () {{
      setTimeout(function () {{
        window.location.href = {};
      }}, 150);
    }});
  </script>
</head>
<body>
  <main class="install-shell">
    <section class="install-card">
      <img src="{}" alt="{}" class="install-icon" width="60" height="60">
      <h1 class="install-title">Cài đặt {}</h1>
      <p class="install-sub">Hộp thoại cài đặt iOS sẽ tự động bật lên trên Safari. Nếu chưa thấy, bấm nút bên dưới.</p>
      <div class="install-actions">
        <a href="{}" class="btn">Cài đặt trực tiếp (OTA)</a>
      </div>
    </section>
  </main>
</body>
</html>"#,
        xml_escape(&meta.app_name),
        serde_json::to_string(&itms_url).unwrap_or_else(|_| "\"#\"".to_string()),
        xml_escape(&meta.icon),
        xml_escape(&meta.app_name),
        xml_escape(&meta.app_name),
        xml_escape(&itms_url),
    );

    Html(html).into_response()
}

async fn api_v1_check_cert(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Response {
    let tmp_dir = std::env::temp_dir().join(format!("signapps_chk_{}", uuid::Uuid::new_v4().simple()));
    let unpacked_dir = tmp_dir.join("unpacked");
    if let Err(e) = fs::create_dir_all(&unpacked_dir) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi tạo thư mục tạm: {e}"));
    }

    let mut password_input: Option<String> = None;
    let mut uploaded_zip: Option<Vec<u8>> = None;
    let mut uploaded_p12: Option<Vec<u8>> = None;
    let mut uploaded_mp: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        let file_name = field.file_name().unwrap_or("").to_string();
        if name == "password" {
            if let Ok(txt) = field.text().await {
                password_input = Some(txt);
            }
            continue;
        }
        let Ok(bytes) = field.bytes().await else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".zip") || bytes.starts_with(b"PK") {
            uploaded_zip = Some(bytes.to_vec());
        } else if lower.ends_with(".p12") {
            uploaded_p12 = Some(bytes.to_vec());
        } else if lower.ends_with(".mobileprovision") {
            uploaded_mp = Some(bytes.to_vec());
        } else if lower == "cert.txt" || lower == "password.txt" {
            if let Ok(txt) = String::from_utf8(bytes.to_vec()) {
                let t = txt.trim().to_string();
                if !t.is_empty() && password_input.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    password_input = Some(t);
                }
            }
        }
    }

    let zip_path = tmp_dir.join("certificate.zip");
    if let Some(zip_bytes) = uploaded_zip {
        if fs::write(&zip_path, &zip_bytes).is_err() || archive::extract_zip(&zip_path, &unpacked_dir).is_err() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return json_err(StatusCode::BAD_REQUEST, "Tệp ZIP chứng chỉ không hợp lệ.");
        }
    } else if let Some(p12_bytes) = uploaded_p12 {
        if fs::write(unpacked_dir.join("cert.p12"), &p12_bytes).is_err() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Lỗi lưu tệp .p12.");
        }
        if let Some(mp_bytes) = uploaded_mp {
            let _ = fs::write(unpacked_dir.join("cert.mobileprovision"), &mp_bytes);
        }
    } else {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(
            StatusCode::BAD_REQUEST,
            "Vui lòng gửi tệp .zip chứng chỉ hoặc tệp .p12 (kèm .mobileprovision nếu có).",
        );
    }

    let Some(p12_path) = find_file_with_ext(&unpacked_dir, "p12") else {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(StatusCode::BAD_REQUEST, "Không tìm thấy tệp .p12.");
    };
    let mp_path = find_file_with_ext(&unpacked_dir, "mobileprovision");

    let user_pw = password_input.unwrap_or_default().trim().to_string();
    let detected_pw = find_cert_password(&unpacked_dir);
    let password = if !user_pw.is_empty() && user_pw != "1" {
        user_pw
    } else if let Some(dp) = detected_pw {
        dp
    } else if !user_pw.is_empty() {
        user_pw
    } else {
        "1".to_string()
    };

    let p12_info = match cert::parse_p12_file(&p12_path, &password) {
        Ok(info) => info,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return json_err(StatusCode::BAD_REQUEST, &e);
        }
    };
    let mp_info = mp_path.as_deref().and_then(|p| cert::parse_mobileprovision_file(p).ok());
    let ocsp = cert::check_apple_ocsp(&state.http, &p12_info.leaf_der, &p12_info.issuer_cn).await;
    let revocation_status =
        compute_revocation_status(ocsp.revoked, &ocsp.status, p12_info.days_left);

    let team_id = if !p12_info.org_unit.is_empty() {
        p12_info.org_unit.clone()
    } else {
        mp_info
            .as_ref()
            .and_then(|m| m.team_identifiers.first().cloned())
            .unwrap_or_default()
    };

    let _ = fs::remove_dir_all(&tmp_dir);

    Json(json!({
        "success": true,
        "cert": {
            "commonName": p12_info.common_name,
            "teamName": mp_info.as_ref().map(|m| m.team_name.as_str()).unwrap_or(""),
            "teamId": team_id,
            "expiresAt": p12_info.expires_at,
            "expiresDisplay": p12_info.expires_display,
            "daysLeft": p12_info.days_left,
            "deviceCount": mp_info.as_ref().map(|m| m.device_count).unwrap_or(0),
            "provisionsAll": mp_info.as_ref().map(|m| m.provisions_all).unwrap_or(false),
            "revocationStatus": revocation_status,
            "revoked": ocsp.revoked,
        }
    }))
    .into_response()
}

async fn api_v1_sign(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let tmp_dir = std::env::temp_dir().join(format!("signapps_v1_{}", uuid::Uuid::new_v4().simple()));
    let unpacked_dir = tmp_dir.join("unpacked");
    if let Err(e) = fs::create_dir_all(&unpacked_dir) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi tạo thư mục tạm: {e}"));
    }

    let mut app_id = String::new();
    let mut app_name = String::new();
    let mut bundle_id = String::new();
    let mut password_input: Option<String> = None;
    let mut uploaded_zip: Option<Vec<u8>> = None;
    let mut uploaded_p12: Option<Vec<u8>> = None;
    let mut uploaded_mp: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        let file_name = field.file_name().unwrap_or("").to_string();
        match name.as_str() {
            "appId" | "app_id" | "app" => {
                if let Ok(txt) = field.text().await {
                    app_id = txt.trim().to_ascii_lowercase();
                }
                continue;
            }
            "appName" | "app_name" | "name" => {
                if let Ok(txt) = field.text().await {
                    app_name = txt.trim().to_string();
                }
                continue;
            }
            "bundleId" | "bundle_id" | "identifier" => {
                if let Ok(txt) = field.text().await {
                    bundle_id = txt.trim().to_string();
                }
                continue;
            }
            "password" | "p12Password" => {
                if let Ok(txt) = field.text().await {
                    password_input = Some(txt);
                }
                continue;
            }
            _ => {}
        }

        let Ok(bytes) = field.bytes().await else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".zip") || bytes.starts_with(b"PK") {
            uploaded_zip = Some(bytes.to_vec());
        } else if lower.ends_with(".p12") || name == "p12" {
            uploaded_p12 = Some(bytes.to_vec());
        } else if lower.ends_with(".mobileprovision") || name == "mobileprovision" {
            uploaded_mp = Some(bytes.to_vec());
        } else if lower == "cert.txt" || lower == "password.txt" {
            if let Ok(txt) = String::from_utf8(bytes.to_vec()) {
                let t = txt.trim().to_string();
                if !t.is_empty() && password_input.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    password_input = Some(t);
                }
            }
        }
    }

    let Some(app) = ALLOWED_APPS.iter().find(|a| a.id == app_id.as_str()) else {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(
            StatusCode::BAD_REQUEST,
            "appId không hợp lệ. Hỗ trợ: esign2, feather, gbox, ksign, lcsign, scarlet.",
        );
    };

    let zip_path = tmp_dir.join("certificate.zip");
    if let Some(zip_bytes) = uploaded_zip {
        if fs::write(&zip_path, &zip_bytes).is_err() || archive::extract_zip(&zip_path, &unpacked_dir).is_err() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return json_err(StatusCode::BAD_REQUEST, "Tệp ZIP chứng chỉ không hợp lệ.");
        }
    } else if let (Some(p12_bytes), Some(mp_bytes)) = (uploaded_p12, uploaded_mp) {
        if fs::write(unpacked_dir.join("cert.p12"), &p12_bytes).is_err()
            || fs::write(unpacked_dir.join("cert.mobileprovision"), &mp_bytes).is_err()
        {
            let _ = fs::remove_dir_all(&tmp_dir);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Lỗi lưu tệp chứng chỉ.");
        }
    } else {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(
            StatusCode::BAD_REQUEST,
            "Vui lòng gửi 1 tệp .zip chứng chỉ hoặc cả hai tệp .p12 và .mobileprovision.",
        );
    }

    let Some(p12_path) = find_file_with_ext(&unpacked_dir, "p12") else {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(StatusCode::BAD_REQUEST, "Không tìm thấy tệp .p12.");
    };
    let Some(mp_path) = find_file_with_ext(&unpacked_dir, "mobileprovision") else {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(StatusCode::BAD_REQUEST, "Không tìm thấy tệp .mobileprovision.");
    };

    let user_pw = password_input.unwrap_or_default().trim().to_string();
    let detected_pw = find_cert_password(&unpacked_dir);
    let password = if !user_pw.is_empty() && user_pw != "1" {
        user_pw
    } else if let Some(dp) = detected_pw {
        dp
    } else if !user_pw.is_empty() {
        user_pw
    } else {
        "1".to_string()
    };

    let p12_info = match cert::parse_p12_file(&p12_path, &password) {
        Ok(info) => info,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return json_err(StatusCode::BAD_REQUEST, &e);
        }
    };
    let mp_info = cert::parse_mobileprovision_file(&mp_path).ok();
    let ocsp = cert::check_apple_ocsp(&state.http, &p12_info.leaf_der, &p12_info.issuer_cn).await;
    let revocation_status =
        compute_revocation_status(ocsp.revoked, &ocsp.status, p12_info.days_left);

    let source_ipa = state.ipas_dir.join(app.file);
    if !source_ipa.is_file() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(StatusCode::NOT_FOUND, "Không tìm thấy tệp IPA gốc trên máy chủ.");
    }

    cleanup_old_dirs(&state.signed_dir, Duration::from_secs(30 * 60), 8);

    let sign_id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
    let out_dir = state.signed_dir.join(&sign_id);
    if let Err(e) = fs::create_dir_all(&out_dir) {
        let _ = fs::remove_dir_all(&tmp_dir);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Lỗi tạo thư mục ký: {e}"));
    }
    let out_ipa = out_dir.join("app.ipa");

    let opts = signing::SignOptions {
        ipa_path: source_ipa.to_string_lossy().to_string(),
        output_ipa_path: out_ipa.to_string_lossy().to_string(),
        p12_path: p12_path.to_string_lossy().to_string(),
        p12_password: password,
        mobileprovision_path: mp_path.to_string_lossy().to_string(),
        app_name,
        bundle_id,
        version: String::new(),
        inject_signing_assets: app.inject_signing_assets,
        zip_level: 1,
    };

    let sign_res = tokio::task::spawn_blocking(move || signing::sign_ipa(&opts)).await;
    let _ = fs::remove_dir_all(&tmp_dir);

    let result = match sign_res {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let _ = fs::remove_dir_all(&out_dir);
            return json_err(StatusCode::BAD_REQUEST, &format!("Ký IPA thất bại: {e}"));
        }
        Err(_) => {
            let _ = fs::remove_dir_all(&out_dir);
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Lỗi hệ thống khi xử lý ký IPA.");
        }
    };

    let meta = SignedMeta {
        id: sign_id.clone(),
        app_id: app.id.to_string(),
        app_name: result.final_app_name.clone(),
        bundle_id: result.final_bundle_id.clone(),
        version: result.final_version.clone(),
        icon: app.icon.to_string(),
        size_bytes: result.output_bytes,
    };
    let _ = fs::write(
        out_dir.join("meta.json"),
        serde_json::to_vec(&meta).unwrap_or_default(),
    );

    let origin = resolve_origin(&headers);
    let manifest_url = format!("{origin}/signed/{sign_id}/manifest.plist");
    let download_url = format!("{origin}/signed/{sign_id}/app.ipa");
    let install_url = format!("itms-services://?action=download-manifest&url={manifest_url}");
    let short_url = format!("{origin}/install?id={sign_id}");

    let qr_svg = QrCode::new(short_url.as_bytes())
        .map(|code| {
            code.render::<svg::Color>()
                .min_dimensions(180, 180)
                .dark_color(svg::Color("#1c1c1e"))
                .light_color(svg::Color("#f2f2f7"))
                .build()
        })
        .unwrap_or_default();

    let team_id = if !p12_info.org_unit.is_empty() {
        p12_info.org_unit.clone()
    } else {
        mp_info
            .as_ref()
            .and_then(|m| m.team_identifiers.first().cloned())
            .unwrap_or_default()
    };

    Json(json!({
        "success": true,
        "id": sign_id,
        "appId": meta.app_id,
        "appName": meta.app_name,
        "bundleId": meta.bundle_id,
        "version": meta.version,
        "sizeBytes": meta.size_bytes,
        "installUrl": install_url,
        "manifestUrl": manifest_url,
        "downloadUrl": download_url,
        "shortUrl": short_url,
        "qrSvg": qr_svg,
        "cert": {
            "commonName": p12_info.common_name,
            "teamId": team_id,
            "expiresDisplay": p12_info.expires_display,
            "daysLeft": p12_info.days_left,
            "revocationStatus": revocation_status,
            "revoked": ocsp.revoked,
        }
    }))
    .into_response()
}

async fn api_v1_signed_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_valid_id(&id) {
        return json_err(StatusCode::BAD_REQUEST, "Mã phiên ký không hợp lệ.");
    }
    let meta_path = state.signed_dir.join(&id).join("meta.json");
    let Ok(bytes) = fs::read(&meta_path) else {
        return json_err(StatusCode::NOT_FOUND, "Tệp đã ký không tồn tại hoặc đã hết hạn.");
    };
    let Ok(meta) = serde_json::from_slice::<SignedMeta>(&bytes) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Metadata lỗi.");
    };
    let origin = resolve_origin(&headers);
    let manifest_url = format!("{origin}/signed/{id}/manifest.plist");
    let download_url = format!("{origin}/signed/{id}/app.ipa");
    let install_url = format!("itms-services://?action=download-manifest&url={manifest_url}");
    let short_url = format!("{origin}/install?id={id}");

    Json(json!({
        "success": true,
        "id": meta.id,
        "appId": meta.app_id,
        "appName": meta.app_name,
        "bundleId": meta.bundle_id,
        "version": meta.version,
        "sizeBytes": meta.size_bytes,
        "installUrl": install_url,
        "manifestUrl": manifest_url,
        "downloadUrl": download_url,
        "shortUrl": short_url,
    }))
    .into_response()
}

async fn api_docs() -> Response {
    const API_BASE: &str = "https://signipa-whml.onrender.com";
    let origin = API_BASE;
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>API Docs — SignApps</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      background: #f2f2f7;
      color: #1c1c1e;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
      font-size: 14px;
      line-height: 1.55;
      padding: 20px 16px 40px;
    }}
    .wrap {{ max-width: 760px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }}
    .card {{ background: #fff; border: 1px solid rgba(60,60,67,.12); border-radius: 14px; padding: 16px; }}
    h1 {{ font-size: 20px; font-weight: 700; margin-bottom: 4px; }}
    h2 {{ font-size: 15px; font-weight: 700; margin-bottom: 8px; }}
    p {{ color: #48484a; margin-bottom: 8px; }}
    .muted {{ color: #8e8e93; font-size: 13px; }}
    .ep {{ display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; font-weight: 600; background: #e8f2ff; color: #0066d6; padding: 2px 8px; border-radius: 6px; margin-right: 6px; }}
    pre {{ background: #f2f2f7; border: 1px solid rgba(60,60,67,.1); border-radius: 10px; padding: 12px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; line-height: 1.5; margin-top: 6px; }}
    a {{ color: #007aff; text-decoration: none; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>SignApps Public API</h1>
      <p class="muted">Base URL: <code>{origin}</code> · Gọi trực tiếp URL này để không tốn giới hạn request của Cloudflare Pages · Hỗ trợ CORS cho mọi website.</p>
      <p><a href="/">← Quay lại trang chính</a></p>
    </div>

    <div class="card">
      <h2><span class="ep">GET</span>/api/v1/apps</h2>
      <p>Lấy danh sách 6 ứng dụng hỗ trợ (<code>esign2</code>, <code>feather</code>, <code>gbox</code>, <code>ksign</code>, <code>lcsign</code>, <code>scarlet</code>).</p>
    </div>

    <div class="card">
      <h2><span class="ep">POST</span>/api/v1/check-cert</h2>
      <p>Kiểm tra hạn sử dụng và trạng thái thu hồi Apple OCSP của tệp chứng chỉ (<code>multipart/form-data</code>).</p>
      <pre>curl -X POST {origin}/api/v1/check-cert \
  -F "files=@cert.zip" \
  -F "password=1"</pre>
    </div>

    <div class="card">
      <h2><span class="ep">POST</span>/api/v1/sign</h2>
      <p>Ký trực tiếp 1 trong 6 ứng dụng trong 1 lần gọi (<code>multipart/form-data</code>). Truyền <code>appId</code>, <code>files</code> (hoặc <code>p12</code> + <code>mobileprovision</code>), tuỳ chọn <code>password</code>, <code>appName</code>, <code>bundleId</code>.</p>
      <pre>curl -X POST {origin}/api/v1/sign \
  -F "appId=esign2" \
  -F "files=@cert.zip" \
  -F "password=1"</pre>
      <pre>const form = new FormData();
form.append("appId", "esign2");
form.append("files", certZipFile); // hoặc append("p12", p12File) + append("mobileprovision", mpFile)
form.append("password", "1");

const res = await fetch("{origin}/api/v1/sign", {{ method: "POST", body: form }});
const data = await res.json();
// data.installUrl  -> itms-services://...
// data.downloadUrl -> link tải .ipa
// data.shortUrl    -> trang cài đặt trực tiếp
// data.qrSvg       -> mã QR SVG</pre>
    </div>

    <div class="card">
      <h2><span class="ep">GET</span>/api/v1/signed/:id</h2>
      <p>Lấy lại thông tin &amp; link cài OTA của một phiên ký (tồn tại tối đa 30 phút).</p>
    </div>

    <div class="card">
      <h2><span class="ep">GET</span>/api/udid.mobileconfig</h2>
      <p>Link tải cấu hình lấy UDID tự động trên Safari iOS. Sau khi cài, thiết bị tự quay về <code>/?udid=...</code>.</p>
    </div>
  </div>
</body>
</html>"#,
        origin = xml_escape(&origin)
    );
    Html(html).into_response()
}

#[tokio::main]
async fn main() {
    let ipas_dir = PathBuf::from("ipas");
    let static_dir = PathBuf::from("static");
    let certs_dir = std::env::temp_dir().join("signapps-certs");
    let signed_dir = std::env::temp_dir().join("signapps-signed");
    let _ = fs::create_dir_all(&certs_dir);
    let _ = fs::create_dir_all(&signed_dir);

    let state = AppState {
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .build()
            .expect("HTTP client"),
        ipas_dir,
        certs_dir,
        signed_dir,
    };

    let app = Router::new()
        .route("/api/health", get(api_health))
        .route("/api/apps", get(api_apps))
        .route("/api/docs", get(api_docs))
        .route("/api/v1/apps", get(api_apps))
        .route("/api/v1/check-cert", post(api_v1_check_cert))
        .route("/api/v1/sign", post(api_v1_sign))
        .route("/api/v1/signed/{id}", get(api_v1_signed_info))
        .route("/api/udid.mobileconfig", get(api_udid_mobileconfig))
        .route("/api/udid-callback", post(api_udid_callback))
        .route("/api/certificate/{udid}", get(api_lookup_certificate))
        .route("/api/certificate/load", post(api_load_certificate))
        .route("/api/certificate/upload", post(api_upload_certificate))
        .route("/api/certificate/zip/{token}", get(api_download_cert_zip))
        .route("/api/sign", post(api_sign))
        .route("/signed/{id}/manifest.plist", get(signed_manifest))
        .route("/signed/{id}/app.ipa", get(signed_ipa))
        .route("/install", get(install_page))
        .fallback_service(ServeDir::new(static_dir))
        .layer(DefaultBodyLimit::max(25 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(10000);
    let addr = format!("0.0.0.0:{port}");
    println!("SignApps server listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    axum::serve(listener, app).await.expect("serve");
}
