use crate::{archive, cert, macho};
use cms::builder::{SignedDataBuilder, SignerInfoBuilder};
use cms::cert::CertificateChoices;
use cms::content_info::CmsVersion;
use cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};
use const_oid::db::rfc5911::ID_DATA;
use const_oid::db::rfc5912::ID_SHA_256;
use der::{Decode, Encode};
use goblin::mach::Mach;
use plist::Value;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use x509_cert::Certificate;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_MAGIC: u32 = 0xfeed_face;
const LC_SEGMENT: u32 = 0x1;
const MH_EXECUTE: u32 = 2;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;

const CSMAGIC_REQUIREMENT: u32 = 0xfade_0c00;
const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

const CSSLOT_CODEDIRECTORY: u32 = 0x0000_0000;
const CSSLOT_REQUIREMENTS: u32 = 0x0000_0002;
const CSSLOT_ENTITLEMENTS: u32 = 0x0000_0005;
const CSSLOT_DER_ENTITLEMENTS: u32 = 0x0000_0007;
const CSSLOT_SIGNATURESLOT: u32 = 0x0001_0000;

const APPLE_ROOT_CA_DER: &[u8] = include_bytes!("../assets/apple_root_ca.der");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignOptions {
    pub ipa_path: String,
    pub output_ipa_path: String,
    #[serde(default)]
    pub p12_path: String,
    #[serde(default)]
    pub p12_password: String,
    #[serde(default)]
    pub mobileprovision_path: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub bundle_id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub inject_signing_assets: bool,
    #[serde(default = "default_zip_level")]
    pub zip_level: i32,
}

fn default_zip_level() -> i32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignResult {
    pub output_ipa_path: String,
    pub output_bytes: u64,
    pub final_app_name: String,
    pub final_bundle_id: String,
    pub final_version: String,
    pub frameworks_signed: usize,
    pub code_resources_entries: usize,
    pub cms_attached: bool,
    pub logs: Vec<String>,
}

fn find_app_bundle_dir(payload_dir: &Path) -> Result<PathBuf, String> {
    let entries = fs::read_dir(payload_dir)
        .map_err(|e| format!("Failed reading Payload dir '{}': {e}", payload_dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app") {
            return Ok(p);
        }
    }
    Err("No .app bundle found inside Payload/".to_string())
}

fn collect_files_recursive(_root: &Path, cur: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut items: Vec<PathBuf> = fs::read_dir(cur)
        .map_err(|e| format!("Failed reading '{}': {e}", cur.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    items.sort();
    for p in items {
        if p.is_dir() {
            collect_files_recursive(_root, &p, out)?;
        } else if p.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

fn build_code_resources(app_dir: &Path, executable_name: &str) -> Result<(Vec<u8>, usize), String> {
    let mut files = Vec::new();
    collect_files_recursive(app_dir, app_dir, &mut files)?;

    let mut files_dict = plist::Dictionary::new();
    let mut files2_dict = plist::Dictionary::new();
    let mut count = 0usize;
    let mut buf = vec![0u8; 256 * 1024];

    for path in files {
        let rel = path
            .strip_prefix(app_dir)
            .map_err(|e| format!("Strip prefix error: {e}"))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.starts_with("_CodeSignature/")
            || rel_str == "CodeResources"
            || rel_str == executable_name
            || rel_str == "locversion.plist"
            || rel_str.ends_with("/locversion.plist")
        {
            continue;
        }
        let mut f = fs::File::open(&path)
            .map_err(|e| format!("Failed opening '{}' for CodeResources: {e}", path.display()))?;

        let mut s1 = Sha1::new();
        let mut s2 = Sha256::new();
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("Failed reading '{}' for CodeResources: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            s1.update(&buf[..n]);
            s2.update(&buf[..n]);
        }
        let d1 = s1.finalize().to_vec();
        let d2 = s2.finalize().to_vec();

        files_dict.insert(rel_str.clone(), Value::Data(d1.clone()));
        if rel_str != "Info.plist"
            && rel_str != "PkgInfo"
            && rel_str != ".DS_Store"
            && !rel_str.ends_with("/.DS_Store")
        {
            let mut f2 = plist::Dictionary::new();
            f2.insert("hash".to_string(), Value::Data(d1));
            f2.insert("hash2".to_string(), Value::Data(d2));
            files2_dict.insert(rel_str, Value::Dictionary(f2));
        }
        count += 1;
    }

    let mut root = plist::Dictionary::new();
    root.insert("files".to_string(), Value::Dictionary(files_dict));
    root.insert("files2".to_string(), Value::Dictionary(files2_dict));

    let mut rules = plist::Dictionary::new();
    rules.insert("^.*".to_string(), Value::Boolean(true));
    let mut lproj_rule = plist::Dictionary::new();
    lproj_rule.insert("optional".to_string(), Value::Boolean(true));
    lproj_rule.insert("weight".to_string(), Value::Real(1000.0));
    rules.insert("^.*\\.lproj/".to_string(), Value::Dictionary(lproj_rule.clone()));
    let mut locversion_rule = plist::Dictionary::new();
    locversion_rule.insert("omit".to_string(), Value::Boolean(true));
    locversion_rule.insert("weight".to_string(), Value::Real(1100.0));
    rules.insert(
        "^.*\\.lproj/locversion.plist$".to_string(),
        Value::Dictionary(locversion_rule.clone()),
    );
    let mut base_lproj_rule = plist::Dictionary::new();
    base_lproj_rule.insert("weight".to_string(), Value::Real(1010.0));
    rules.insert("^Base\\.lproj/".to_string(), Value::Dictionary(base_lproj_rule.clone()));
    rules.insert("^version.plist$".to_string(), Value::Boolean(true));
    root.insert("rules".to_string(), Value::Dictionary(rules));

    let mut rules2 = plist::Dictionary::new();
    let mut dsym_rule = plist::Dictionary::new();
    dsym_rule.insert("weight".to_string(), Value::Real(11.0));
    rules2.insert(".*\\.dSYM($|/)".to_string(), Value::Dictionary(dsym_rule));
    rules2.insert("^.*".to_string(), Value::Boolean(true));
    rules2.insert("^.*\\.lproj/".to_string(), Value::Dictionary(lproj_rule));
    rules2.insert(
        "^.*\\.lproj/locversion.plist$".to_string(),
        Value::Dictionary(locversion_rule),
    );
    let mut ds_store_rule = plist::Dictionary::new();
    ds_store_rule.insert("omit".to_string(), Value::Boolean(true));
    ds_store_rule.insert("weight".to_string(), Value::Real(2000.0));
    rules2.insert("^(.*/)?\\.DS_Store$".to_string(), Value::Dictionary(ds_store_rule));
    rules2.insert("^Base\\.lproj/".to_string(), Value::Dictionary(base_lproj_rule));
    let mut w20 = plist::Dictionary::new();
    w20.insert("weight".to_string(), Value::Real(20.0));
    rules2.insert("^embedded\\.provisionprofile$".to_string(), Value::Dictionary(w20.clone()));
    let mut omit_w20 = plist::Dictionary::new();
    omit_w20.insert("omit".to_string(), Value::Boolean(true));
    omit_w20.insert("weight".to_string(), Value::Real(20.0));
    rules2.insert("^Info\\.plist$".to_string(), Value::Dictionary(omit_w20.clone()));
    rules2.insert("^PkgInfo$".to_string(), Value::Dictionary(omit_w20));
    rules2.insert("^version\\.plist$".to_string(), Value::Dictionary(w20));
    root.insert("rules2".to_string(), Value::Dictionary(rules2));

    let mut xml_buf = Vec::new();
    Value::Dictionary(root)
        .to_writer_xml(&mut xml_buf)
        .map_err(|e| format!("Failed writing CodeResources XML: {e}"))?;

    Ok((xml_buf, count))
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

fn der_encode_int(val: i64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0usize;
    if val >= 0 {
        while start < 7 && bytes[start] == 0 && (bytes[start + 1] & 0x80) == 0 {
            start += 1;
        }
    } else {
        while start < 7 && bytes[start] == 0xff && (bytes[start + 1] & 0x80) != 0 {
            start += 1;
        }
    }
    der_tlv(0x02, &bytes[start..])
}

fn der_encode_dict_set(dict: &plist::Dictionary) -> Vec<u8> {
    let mut items: Vec<(&String, &Value)> = dict.iter().collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    let mut encoded_pairs: Vec<Vec<u8>> = Vec::with_capacity(items.len());
    for (k, v) in items {
        let mut pair = der_tlv(0x0c, k.as_bytes());
        pair.extend_from_slice(&der_encode_plist_value(v));
        encoded_pairs.push(der_tlv(0x30, &pair));
    }
    let mut body = Vec::new();
    for p in encoded_pairs {
        body.extend_from_slice(&p);
    }
    der_tlv(0xb0, &body)
}

fn der_encode_plist_value(v: &Value) -> Vec<u8> {
    match v {
        Value::Boolean(b) => der_tlv(0x01, &[if *b { 0xff } else { 0x00 }]),
        Value::Integer(i) => {
            let n = i.as_signed().unwrap_or(0);
            der_encode_int(n)
        }
        Value::String(s) => der_tlv(0x0c, s.as_bytes()),
        Value::Data(d) => der_tlv(0x04, d),
        Value::Array(arr) => {
            let mut body = Vec::new();
            for item in arr {
                body.extend_from_slice(&der_encode_plist_value(item));
            }
            der_tlv(0x30, &body)
        }
        Value::Dictionary(d) => der_encode_dict_set(d),
        _ => der_tlv(0x05, &[]),
    }
}

fn encode_der_entitlements(xml_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let val = Value::from_reader_xml(std::io::Cursor::new(xml_bytes))
        .map_err(|e| format!("Failed parsing entitlements XML for DER: {e}"))?;
    let dict = val
        .as_dictionary()
        .ok_or_else(|| "Entitlements root is not a dictionary".to_string())?;
    let mut app_body = der_encode_int(1);
    app_body.extend_from_slice(&der_encode_dict_set(dict));
    Ok(der_tlv(0x70, &app_body))
}

fn hash_bytes(data: &[u8], use_sha256: bool) -> Vec<u8> {
    if use_sha256 {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().to_vec()
    } else {
        let mut h = Sha1::new();
        h.update(data);
        h.finalize().to_vec()
    }
}

fn has_get_task_allow(entitlements_xml: Option<&[u8]>) -> bool {
    let Some(bytes) = entitlements_xml else {
        return false;
    };
    let Ok(val) = Value::from_reader_xml(std::io::Cursor::new(bytes)) else {
        return false;
    };
    val.as_dictionary()
        .and_then(|d| d.get("get-task-allow"))
        .and_then(|v| v.as_boolean())
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn build_codedirectory_blob(
    bundle_id: &str,
    team_id: Option<&str>,
    code_limit: u32,
    code_bytes: &[u8],
    exec_seg_base: u64,
    exec_seg_limit: u64,
    is_main_binary: bool,
    allow_unsigned: bool,
    adhoc: bool,
    info_plist_bytes: Option<&[u8]>,
    requirements_blob: Option<&[u8]>,
    code_resources_bytes: Option<&[u8]>,
    entitlements_xml_blob: Option<&[u8]>,
    entitlements_der_blob: Option<&[u8]>,
    use_sha256: bool,
) -> Vec<u8> {
    let page_size_shift: u8 = 12; // 4096
    let page_size: usize = 1 << page_size_shift;
    let hash_size: u8 = if use_sha256 { 32 } else { 20 };
    let hash_type: u8 = if use_sha256 { 2 } else { 1 };
    let n_code_slots = ((code_limit as usize) + page_size - 1) / page_size;

    let n_special_slots: u32 = if entitlements_der_blob.is_some() {
        7
    } else if entitlements_xml_blob.is_some() {
        5
    } else if code_resources_bytes.is_some() {
        3
    } else if requirements_blob.is_some() {
        2
    } else if info_plist_bytes.is_some() {
        1
    } else {
        0
    };

    let ident_bytes = bundle_id.as_bytes();
    let team_bytes = team_id.filter(|s| !s.is_empty()).map(|s| s.as_bytes());
    let header_len = 88usize;
    let ident_offset = header_len as u32;
    let team_offset: u32 = if team_bytes.is_some() {
        ident_offset + (ident_bytes.len() as u32) + 1
    } else {
        0
    };
    let strings_len = (ident_bytes.len() + 1) + team_bytes.map(|t| t.len() + 1).unwrap_or(0);
    let special_bytes_len = (n_special_slots as usize) * (hash_size as usize);
    let hash_offset = ident_offset + (strings_len as u32) + (special_bytes_len as u32);
    let total_len = (hash_offset as usize) + n_code_slots * (hash_size as usize);

    let flags: u32 = if adhoc { 0x0000_0002 } else { 0 };
    let exec_seg_flags: u64 = if is_main_binary {
        if allow_unsigned {
            0x11
        } else {
            0x01
        }
    } else {
        0
    };

    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    buf[4..8].copy_from_slice(&(total_len as u32).to_be_bytes());
    buf[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    buf[12..16].copy_from_slice(&flags.to_be_bytes());
    buf[16..20].copy_from_slice(&hash_offset.to_be_bytes());
    buf[20..24].copy_from_slice(&ident_offset.to_be_bytes());
    buf[24..28].copy_from_slice(&n_special_slots.to_be_bytes());
    buf[28..32].copy_from_slice(&(n_code_slots as u32).to_be_bytes());
    buf[32..36].copy_from_slice(&code_limit.to_be_bytes());
    buf[36] = hash_size;
    buf[37] = hash_type;
    buf[38] = 0;
    buf[39] = page_size_shift;
    buf[48..52].copy_from_slice(&team_offset.to_be_bytes());
    buf[64..72].copy_from_slice(&exec_seg_base.to_be_bytes());
    buf[72..80].copy_from_slice(&exec_seg_limit.to_be_bytes());
    buf[80..88].copy_from_slice(&exec_seg_flags.to_be_bytes());

    let id_start = ident_offset as usize;
    buf[id_start..id_start + ident_bytes.len()].copy_from_slice(ident_bytes);
    if let Some(tb) = team_bytes {
        let t_start = team_offset as usize;
        buf[t_start..t_start + tb.len()].copy_from_slice(tb);
    }

    let hs = hash_size as usize;
    if n_special_slots >= 1 {
        if let Some(ip) = info_plist_bytes {
            let off = (hash_offset as usize) - hs;
            buf[off..off + hs].copy_from_slice(&hash_bytes(ip, use_sha256));
        }
    }
    if n_special_slots >= 2 {
        if let Some(req) = requirements_blob {
            let off = (hash_offset as usize) - 2 * hs;
            buf[off..off + hs].copy_from_slice(&hash_bytes(req, use_sha256));
        }
    }
    if n_special_slots >= 3 {
        if let Some(cr) = code_resources_bytes {
            let off = (hash_offset as usize) - 3 * hs;
            buf[off..off + hs].copy_from_slice(&hash_bytes(cr, use_sha256));
        }
    }
    if n_special_slots >= 5 {
        if let Some(ent) = entitlements_xml_blob {
            let off = (hash_offset as usize) - 5 * hs;
            buf[off..off + hs].copy_from_slice(&hash_bytes(ent, use_sha256));
        }
    }
    if n_special_slots >= 7 {
        if let Some(der_ent) = entitlements_der_blob {
            let off = (hash_offset as usize) - 7 * hs;
            buf[off..off + hs].copy_from_slice(&hash_bytes(der_ent, use_sha256));
        }
    }

    let mut cur_hash_off = hash_offset as usize;
    for slot in 0..n_code_slots {
        let start = slot * page_size;
        let end = ((slot + 1) * page_size)
            .min(code_limit as usize)
            .min(code_bytes.len());
        let page = &code_bytes[start..end];
        buf[cur_hash_off..cur_hash_off + hs].copy_from_slice(&hash_bytes(page, use_sha256));
        cur_hash_off += hs;
    }
    buf
}

fn wrap_blob(magic: u32, payload: &[u8]) -> Vec<u8> {
    let total = 8 + payload.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn push_req_data(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    let pad = (4 - (data.len() % 4)) % 4;
    buf.extend(std::iter::repeat_n(0u8, pad));
}

fn build_requirements_blob(bundle_id: &str, subject_cn: Option<&str>) -> Vec<u8> {
    let Some(cn) = subject_cn.filter(|s| !s.is_empty()) else {
        return wrap_blob(CSMAGIC_REQUIREMENTS, &[0, 0, 0, 0]);
    };
    let mut expr = Vec::new();
    expr.extend_from_slice(&1u32.to_be_bytes());
    expr.extend_from_slice(&6u32.to_be_bytes());
    expr.extend_from_slice(&6u32.to_be_bytes());
    expr.extend_from_slice(&6u32.to_be_bytes());
    expr.extend_from_slice(&2u32.to_be_bytes());
    push_req_data(&mut expr, bundle_id.as_bytes());
    expr.extend_from_slice(&15u32.to_be_bytes());
    expr.extend_from_slice(&11u32.to_be_bytes());
    expr.extend_from_slice(&0u32.to_be_bytes());
    push_req_data(&mut expr, b"subject.CN");
    expr.extend_from_slice(&1u32.to_be_bytes());
    push_req_data(&mut expr, cn.as_bytes());
    expr.extend_from_slice(&14u32.to_be_bytes());
    expr.extend_from_slice(&1u32.to_be_bytes());
    push_req_data(&mut expr, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x02, 0x01]);
    expr.extend_from_slice(&0u32.to_be_bytes());
    let req_blob = wrap_blob(CSMAGIC_REQUIREMENT, &expr);

    let total_len = 20 + req_blob.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CSMAGIC_REQUIREMENTS.to_be_bytes());
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&3u32.to_be_bytes());
    out.extend_from_slice(&20u32.to_be_bytes());
    out.extend_from_slice(&req_blob);
    out
}

fn adapt_entitlements_for_bundle(
    entitlements_xml: &[u8],
    bundle_id: &str,
    team_id: Option<&str>,
) -> Vec<u8> {
    let Ok(mut val) = Value::from_reader(std::io::Cursor::new(entitlements_xml)) else {
        return entitlements_xml.to_vec();
    };
    let Some(dict) = val.as_dictionary_mut() else {
        return entitlements_xml.to_vec();
    };
    if let Some(tid) = team_id.filter(|s| !s.is_empty()) {
        if let Some(app_id) = dict.get("application-identifier").and_then(|v| v.as_string()) {
            if let Some(prefix) = app_id.strip_suffix(".*") {
                dict.insert(
                    "application-identifier".to_string(),
                    Value::String(format!("{prefix}.{bundle_id}")),
                );
            } else if app_id == "*" {
                dict.insert(
                    "application-identifier".to_string(),
                    Value::String(format!("{tid}.{bundle_id}")),
                );
            }
        } else {
            dict.insert(
                "application-identifier".to_string(),
                Value::String(format!("{tid}.{bundle_id}")),
            );
        }
        if !dict.contains_key("com.apple.developer.team-identifier") {
            dict.insert(
                "com.apple.developer.team-identifier".to_string(),
                Value::String(tid.to_string()),
            );
        }
    }
    let mut out = Vec::new();
    if val.to_writer_xml(&mut out).is_ok() {
        out
    } else {
        entitlements_xml.to_vec()
    }
}

fn rewrite_nested_bundle_ids(
    bundle_dir: &Path,
    orig_id: &str,
    new_id: &str,
    logs: &mut Vec<String>,
) {
    for sub in ["PlugIns", "Watch", "WatchPlaceholder"] {
        let sub_dir = bundle_dir.join(sub);
        let Ok(entries) = fs::read_dir(&sub_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let info_path = p.join("Info.plist");
            if let Ok(mut val) = Value::from_file(&info_path) {
                if let Some(dict) = val.as_dictionary_mut() {
                    let mut changed = false;
                    if let Some(cur_id) = dict
                        .get("CFBundleIdentifier")
                        .and_then(|v| v.as_string())
                        .map(|s| s.to_string())
                    {
                        if let Some(suffix) = cur_id.strip_prefix(orig_id) {
                            let updated = format!("{new_id}{suffix}");
                            dict.insert("CFBundleIdentifier".to_string(), Value::String(updated.clone()));
                            logs.push(format!("Rewrote nested bundle ID: {cur_id} -> {updated}"));
                            changed = true;
                        }
                    }
                    if changed {
                        let _ = val.to_file_xml(&info_path);
                    }
                }
            }
            if sub == "Watch" || sub == "WatchPlaceholder" {
                rewrite_nested_bundle_ids(&p, orig_id, new_id, logs);
            }
        }
    }
}

fn extract_issuer_cn(cert: &Certificate) -> String {
    for rdn in &cert.tbs_certificate.issuer.0 {
        for atv in rdn.0.iter() {
            if atv.oid.to_string() == "2.5.4.3" {
                if let Ok(s) = std::str::from_utf8(atv.value.value()) {
                    return s.to_string();
                }
            }
        }
    }
    String::new()
}

fn extract_subject_cn(cert: &Certificate) -> String {
    for rdn in &cert.tbs_certificate.subject.0 {
        for atv in rdn.0.iter() {
            if atv.oid.to_string() == "2.5.4.3" {
                if let Ok(s) = std::str::from_utf8(atv.value.value()) {
                    return s.to_string();
                }
            }
        }
    }
    String::new()
}

fn build_cms_signature_if_p12(
    p12_path: &str,
    p12_password: &str,
    cd_sha256: &[u8],
) -> Result<Vec<u8>, String> {
    if p12_path.is_empty() {
        return Ok(Vec::new());
    }
    let bytes =
        fs::read(p12_path).map_err(|e| format!("Failed reading .p12 '{}': {e}", p12_path))?;
    let keystore = p12_keystore::KeyStore::from_pkcs12(&bytes, p12_password)
        .map_err(|e| format!("Failed parsing .p12: {e}"))?;

    for (_alias, entry) in keystore.entries() {
        if let p12_keystore::KeyStoreEntry::PrivateKeyChain(chain) = entry {
            let priv_key = RsaPrivateKey::from_pkcs8_der(chain.key())
                .map_err(|e| format!("Failed decoding PKCS#8 private key: {e}"))?;
            let signing_key = SigningKey::<Sha256>::new(priv_key);

            let cert_chain: Vec<Certificate> = chain
                .chain()
                .iter()
                .filter_map(|c| Certificate::from_der(c.as_der()).ok())
                .collect();
            let leaf_cert = cert_chain
                .first()
                .ok_or_else(|| "No leaf X.509 certificate in .p12".to_string())?
                .clone();

            let digest_alg = AlgorithmIdentifierOwned {
                oid: ID_SHA_256,
                parameters: None,
            };
            let signer_id = SignerIdentifier::IssuerAndSerialNumber(
                cms::cert::IssuerAndSerialNumber {
                    issuer: leaf_cert.tbs_certificate.issuer.clone(),
                    serial_number: leaf_cert.tbs_certificate.serial_number.clone(),
                },
            );

            let encap = EncapsulatedContentInfo {
                econtent_type: ID_DATA,
                econtent: None,
            };

            let mut builder = SignedDataBuilder::new(&encap);
            builder
                .add_digest_algorithm(digest_alg.clone())
                .map_err(|e| format!("CMS add_digest_algorithm failed: {e}"))?;
            let cert_count = cert_chain.len();
            let has_root_ca = cert_chain
                .iter()
                .any(|c| extract_subject_cn(c).contains("Apple Root CA"));
            for c in cert_chain {
                builder
                    .add_certificate(CertificateChoices::Certificate(c))
                    .map_err(|e| format!("CMS add_certificate failed: {e}"))?;
            }
            if cert_count == 1 {
                let issuer_cn = extract_issuer_cn(&leaf_cert);
                let leaf_der = leaf_cert.to_der().unwrap_or_default();
                let wwdr_bytes = cert::resolve_wwdr_der_blocking(&leaf_der, &issuer_cn);
                if let Ok(wwdr) = Certificate::from_der(&wwdr_bytes) {
                    let _ = builder.add_certificate(CertificateChoices::Certificate(wwdr));
                }
            }
            if !has_root_ca {
                if let Ok(root_ca) = Certificate::from_der(APPLE_ROOT_CA_DER) {
                    let _ = builder.add_certificate(CertificateChoices::Certificate(root_ca));
                }
            }

            let cd_sha256_hash = Sha256::digest(cd_sha256);

            let mut signer_builder = SignerInfoBuilder::new(
                &signing_key,
                signer_id,
                digest_alg.clone(),
                &encap,
                Some(cd_sha256_hash.as_slice()),
            )
            .map_err(|e| format!("CMS SignerInfoBuilder init failed: {e}"))?;

            // 1.2.840.113635.100.9.1: Apple cdhashes XML plist (SHA-256 CodeDirectory)
            let mut plist_dict = plist::Dictionary::new();
            plist_dict.insert(
                "cdhashes".to_string(),
                Value::Array(vec![Value::Data(cd_sha256_hash[..20].to_vec())]),
            );
            let mut plist_xml = Vec::new();
            if Value::Dictionary(plist_dict).to_writer_xml(&mut plist_xml).is_ok() {
                let plist_octets = der_tlv(0x04, &plist_xml);
                if let Ok(any_val) = der::Any::from_der(&plist_octets) {
                    let mut set_vals = der::asn1::SetOfVec::new();
                    if set_vals.insert(any_val).is_ok() {
                        let attr = x509_cert::attr::Attribute {
                            oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113635.100.9.1"),
                            values: set_vals,
                        };
                        let _ = signer_builder.add_signed_attribute(attr);
                    }
                }
            }

            // 1.2.840.113635.100.9.2: Apple cdhashes DER (SHA-256)
            let mut seq_body = ID_SHA_256
                .to_der()
                .map_err(|e| format!("CDHashes sha256 oid encode failed: {e}"))?;
            seq_body.extend_from_slice(&der_tlv(0x04, cd_sha256_hash.as_slice()));
            let cdhash_sha256_der = der_tlv(0x30, &seq_body);
            if let Ok(any_val) = der::Any::from_der(&cdhash_sha256_der) {
                let mut set_vals = der::asn1::SetOfVec::new();
                if set_vals.insert(any_val).is_ok() {
                    let attr = x509_cert::attr::Attribute {
                        oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113635.100.9.2"),
                        values: set_vals,
                    };
                    let _ = signer_builder.add_signed_attribute(attr);
                }
            }

            builder
                .add_signer_info::<SigningKey<Sha256>, rsa::pkcs1v15::Signature>(signer_builder)
                .map_err(|e| format!("CMS add_signer_info failed: {e}"))?;

            let content_info = builder.build().map_err(|e| format!("CMS build failed: {e}"))?;
            let _ = CmsVersion::V1;
            return content_info
                .to_der()
                .map_err(|e| format!("CMS to_der failed: {e}"));
        }
    }
    Ok(Vec::new())
}

fn build_superblob(entries: Vec<(u32, Vec<u8>)>) -> Vec<u8> {
    let count = entries.len() as u32;
    let header_size = 12 + (entries.len() * 8);
    let mut total_size = header_size;
    for (_, b) in &entries {
        total_size += b.len();
    }

    let mut out = vec![0u8; total_size];
    out[0..4].copy_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    out[4..8].copy_from_slice(&(total_size as u32).to_be_bytes());
    out[8..12].copy_from_slice(&count.to_be_bytes());

    let mut cur_offset = header_size;
    for (idx, (slot_type, blob)) in entries.iter().enumerate() {
        let index_off = 12 + idx * 8;
        out[index_off..index_off + 4].copy_from_slice(&slot_type.to_be_bytes());
        out[index_off + 4..index_off + 8].copy_from_slice(&(cur_offset as u32).to_be_bytes());
        out[cur_offset..cur_offset + blob.len()].copy_from_slice(blob);
        cur_offset += blob.len();
    }
    out
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn sign_thin_macho_bytes(
    bytes: &mut Vec<u8>,
    bundle_id: &str,
    team_id: Option<&str>,
    subject_cn: Option<&str>,
    is_main_binary: bool,
    info_plist_bytes: Option<&[u8]>,
    code_resources_bytes: Option<&[u8]>,
    entitlements_xml: Option<&[u8]>,
    p12_path: &str,
    p12_password: &str,
) -> Result<bool, String> {
    if bytes.len() < 28 {
        return Err("Only thin Mach-O binaries are supported for signing".to_string());
    }
    let magic_le = read_u32_le(bytes, 0);
    let is64 = magic_le == MH_MAGIC_64;
    if !is64 && magic_le != MH_MAGIC {
        return Err("Only thin Mach-O binaries are supported for signing".to_string());
    }
    let header_size: usize = if is64 { 32 } else { 28 };

    let filetype = read_u32_le(bytes, 12);
    let is_main_exec = is_main_binary && filetype == MH_EXECUTE;
    let effective_ent = entitlements_xml;
    let mut ncmds = read_u32_le(bytes, 16);
    let mut sizeofcmds = read_u32_le(bytes, 20);
    let cmds_end = header_size + sizeofcmds as usize;

    let mut off = header_size;
    let mut code_sig_cmd_off: Option<usize> = None;
    let mut existing_dataoff: Option<usize> = None;
    let mut linkedit_cmd_off: Option<usize> = None;
    let mut text_base: u64 = 0;
    let mut text_limit: u64 = 0;

    for _ in 0..ncmds {
        if off + 8 > cmds_end || off + 8 > bytes.len() {
            break;
        }
        let cmd = read_u32_le(bytes, off);
        let cmdsize = read_u32_le(bytes, off + 4) as usize;
        if cmdsize < 8 || off + cmdsize > bytes.len() {
            break;
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            code_sig_cmd_off = Some(off);
            existing_dataoff = Some(read_u32_le(bytes, off + 8) as usize);
        } else if (is64 && cmd == LC_SEGMENT_64 && cmdsize >= 72)
            || (!is64 && cmd == LC_SEGMENT && cmdsize >= 56)
        {
            if let Ok(segname) = std::str::from_utf8(&bytes[off + 8..off + 24]) {
                let clean = segname.trim_end_matches('\0');
                if clean == "__LINKEDIT" {
                    linkedit_cmd_off = Some(off);
                } else if clean == "__TEXT" {
                    if is64 {
                        text_base = u64::from_le_bytes(bytes[off + 40..off + 48].try_into().unwrap());
                        text_limit = u64::from_le_bytes(bytes[off + 48..off + 56].try_into().unwrap());
                    } else {
                        text_base = read_u32_le(bytes, off + 32) as u64;
                        text_limit = read_u32_le(bytes, off + 36) as u64;
                    }
                }
            }
        }
        off += cmdsize;
    }

    let sig_offset = match existing_dataoff {
        Some(d) if d <= bytes.len() => d,
        _ => (bytes.len() + 15) & !15,
    };
    bytes.resize(sig_offset, 0);

    if code_sig_cmd_off.is_none() && cmds_end + 16 <= bytes.len() {
        let cs_off = cmds_end;
        write_u32_le(bytes, cs_off, LC_CODE_SIGNATURE);
        write_u32_le(bytes, cs_off + 4, 16);
        write_u32_le(bytes, cs_off + 8, sig_offset as u32);
        write_u32_le(bytes, cs_off + 12, 0);
        ncmds += 1;
        sizeofcmds += 16;
        write_u32_le(bytes, 16, ncmds);
        write_u32_le(bytes, 20, sizeofcmds);
        code_sig_cmd_off = Some(cs_off);
    }

    let req_blob = Some(build_requirements_blob(bundle_id, subject_cn));
    let ent_xml_blob = effective_ent.map(|e| wrap_blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, e));
    let ent_der_blob = effective_ent
        .and_then(|e| encode_der_entitlements(e).ok())
        .map(|d| wrap_blob(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, &d));
    let adhoc = p12_path.is_empty();

    let allow_unsigned = has_get_task_allow(effective_ent);
    let build_all_slots = |code_slice: &[u8]| -> Result<(Vec<u8>, bool), String> {
        let cd_sha256 = build_codedirectory_blob(
            bundle_id,
            team_id,
            sig_offset as u32,
            code_slice,
            text_base,
            text_limit,
            is_main_exec,
            allow_unsigned,
            adhoc,
            info_plist_bytes,
            req_blob.as_deref(),
            code_resources_bytes,
            ent_xml_blob.as_deref(),
            ent_der_blob.as_deref(),
            true,
        );
        let mut slots: Vec<(u32, Vec<u8>)> = vec![(CSSLOT_CODEDIRECTORY, cd_sha256.clone())];
        if let Some(ref rb) = req_blob {
            slots.push((CSSLOT_REQUIREMENTS, rb.clone()));
        }
        if let Some(ref eb) = ent_xml_blob {
            slots.push((CSSLOT_ENTITLEMENTS, eb.clone()));
        }
        if let Some(ref deb) = ent_der_blob {
            slots.push((CSSLOT_DER_ENTITLEMENTS, deb.clone()));
        }
        let cms_der = build_cms_signature_if_p12(p12_path, p12_password, &cd_sha256)?;
        let cms_attached = !cms_der.is_empty();
        if cms_attached {
            slots.push((CSSLOT_SIGNATURESLOT, wrap_blob(CSMAGIC_BLOBWRAPPER, &cms_der)));
        }
        Ok((build_superblob(slots), cms_attached))
    };

    let (dry_sb, _) = build_all_slots(&bytes[..sig_offset])?;
    let reserved_sig_size = (dry_sb.len() + 64 + 15) & !15;

    if let Some(cs_off) = code_sig_cmd_off {
        write_u32_le(bytes, cs_off + 8, sig_offset as u32);
        write_u32_le(bytes, cs_off + 12, reserved_sig_size as u32);
    }
    if let Some(le_off) = linkedit_cmd_off {
        if is64 {
            let le_fileoff = u64::from_le_bytes(bytes[le_off + 40..le_off + 48].try_into().unwrap());
            let new_filesize = ((sig_offset + reserved_sig_size) as u64).saturating_sub(le_fileoff);
            let new_vmsize = (new_filesize + 0x3fff) & !0x3fff;
            write_u64_le(bytes, le_off + 32, new_vmsize);
            write_u64_le(bytes, le_off + 48, new_filesize);
        } else {
            let le_fileoff = read_u32_le(bytes, le_off + 32) as u64;
            let new_filesize = ((sig_offset + reserved_sig_size) as u64).saturating_sub(le_fileoff);
            let new_vmsize = (new_filesize + 0xfff) & !0xfff;
            write_u32_le(bytes, le_off + 28, new_vmsize as u32);
            write_u32_le(bytes, le_off + 36, new_filesize as u32);
        }
    }

    let (mut final_sb, cms_attached) = build_all_slots(&bytes[..sig_offset])?;
    if final_sb.len() > reserved_sig_size {
        return Err(format!(
            "Code signature size {} exceeded reserved {}",
            final_sb.len(),
            reserved_sig_size
        ));
    }
    final_sb.resize(reserved_sig_size, 0);
    bytes.extend_from_slice(&final_sb);

    Mach::parse(bytes).map_err(|e| format!("Signed Mach-O validation failed: {e}"))?;
    Ok(cms_attached)
}

#[allow(clippy::too_many_arguments)]
fn sign_fat_macho_bytes(
    bytes: &mut Vec<u8>,
    bundle_id: &str,
    team_id: Option<&str>,
    subject_cn: Option<&str>,
    is_main_binary: bool,
    info_plist_bytes: Option<&[u8]>,
    code_resources_bytes: Option<&[u8]>,
    entitlements_xml: Option<&[u8]>,
    p12_path: &str,
    p12_password: &str,
) -> Result<bool, String> {
    if bytes.len() < 8 {
        return Err("Truncated Fat Mach-O".to_string());
    }
    let magic = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let is_fat64 = magic == FAT_MAGIC_64;
    let nfat = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let entry_size = if is_fat64 { 32 } else { 20 };
    if bytes.len() < 8 + nfat * entry_size {
        return Err("Invalid Fat Mach-O header".to_string());
    }

    let mut slices: Vec<(Vec<u8>, u32, usize)> = Vec::with_capacity(nfat);
    let mut any_cms = false;
    let mut raw_slices: Vec<(Vec<u8>, u32, bool)> = Vec::with_capacity(nfat);

    for i in 0..nfat {
        let eoff = 8 + i * entry_size;
        let (slice_off, slice_size, align) = if is_fat64 {
            let o = u64::from_be_bytes(bytes[eoff + 8..eoff + 16].try_into().unwrap()) as usize;
            let s = u64::from_be_bytes(bytes[eoff + 16..eoff + 24].try_into().unwrap()) as usize;
            let a = u32::from_be_bytes(bytes[eoff + 24..eoff + 28].try_into().unwrap());
            (o, s, a)
        } else {
            let o = u32::from_be_bytes(bytes[eoff + 8..eoff + 12].try_into().unwrap()) as usize;
            let s = u32::from_be_bytes(bytes[eoff + 12..eoff + 16].try_into().unwrap()) as usize;
            let a = u32::from_be_bytes(bytes[eoff + 16..eoff + 20].try_into().unwrap());
            (o, s, a)
        };
        if slice_off + slice_size > bytes.len() {
            return Err("Fat slice out of bounds".to_string());
        }
        let slice = bytes[slice_off..slice_off + slice_size].to_vec();
        let is_64 = slice.len() >= 4 && read_u32_le(&slice, 0) == MH_MAGIC_64;
        raw_slices.push((slice, align.clamp(12, 16), is_64));
    }

    for (src_idx, (mut slice, align, is_64)) in raw_slices.into_iter().enumerate() {
        let is_32 = slice.len() >= 4 && read_u32_le(&slice, 0) == MH_MAGIC;
        if is_64 || is_32 {
            let mut candidate = slice.clone();
            match sign_thin_macho_bytes(
                &mut candidate,
                bundle_id,
                team_id,
                subject_cn,
                is_main_binary,
                info_plist_bytes,
                code_resources_bytes,
                entitlements_xml,
                p12_path,
                p12_password,
            ) {
                Ok(cms) => {
                    any_cms = any_cms || cms;
                    slice = candidate;
                }
                Err(e) => {
                    if is_64 {
                        return Err(e);
                    }
                    continue;
                }
            }
        }
        slices.push((slice, align, src_idx));
    }

    if slices.len() == 1 {
        *bytes = slices.into_iter().next().unwrap().0;
        return Ok(any_cms);
    }

    let nfat = slices.len();
    let mut out = Vec::new();
    out.extend_from_slice(&(if is_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC }).to_be_bytes());
    out.extend_from_slice(&(nfat as u32).to_be_bytes());
    let mut fat_headers = vec![0u8; nfat * entry_size];
    for (i, (_, _, src_idx)) in slices.iter().enumerate() {
        let eoff_src = 8 + src_idx * entry_size;
        if eoff_src + entry_size <= bytes.len() {
            fat_headers[i * entry_size..(i + 1) * entry_size]
                .copy_from_slice(&bytes[eoff_src..eoff_src + entry_size]);
        }
    }
    out.extend_from_slice(&fat_headers);
    for (i, (slice, align, _)) in slices.iter().enumerate() {
        let align_bytes = 1usize << (*align as usize);
        let pad_off = (out.len() + align_bytes - 1) & !(align_bytes - 1);
        out.resize(pad_off, 0);
        let eoff = 8 + i * entry_size;
        if is_fat64 {
            out[eoff + 8..eoff + 16].copy_from_slice(&(pad_off as u64).to_be_bytes());
            out[eoff + 16..eoff + 24].copy_from_slice(&(slice.len() as u64).to_be_bytes());
        } else {
            out[eoff + 8..eoff + 12].copy_from_slice(&(pad_off as u32).to_be_bytes());
            out[eoff + 12..eoff + 16].copy_from_slice(&(slice.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(slice);
    }
    *bytes = out;
    Ok(any_cms)
}

#[allow(clippy::too_many_arguments)]
fn attach_code_signature(
    macho_path: &Path,
    bundle_id: &str,
    team_id: Option<&str>,
    subject_cn: Option<&str>,
    is_main_binary: bool,
    info_plist_bytes: Option<&[u8]>,
    code_resources_bytes: Option<&[u8]>,
    entitlements_xml: Option<&[u8]>,
    p12_path: &str,
    p12_password: &str,
) -> Result<bool, String> {
    let mut bytes = fs::read(macho_path)
        .map_err(|e| format!("Failed reading Mach-O '{}': {e}", macho_path.display()))?;
    if bytes.len() < 4 {
        return Err("Truncated Mach-O binary".to_string());
    }
    let be_magic = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let cms_attached = if be_magic == FAT_MAGIC || be_magic == FAT_MAGIC_64 {
        sign_fat_macho_bytes(
            &mut bytes,
            bundle_id,
            team_id,
            subject_cn,
            is_main_binary,
            info_plist_bytes,
            code_resources_bytes,
            entitlements_xml,
            p12_path,
            p12_password,
        )?
    } else {
        sign_thin_macho_bytes(
            &mut bytes,
            bundle_id,
            team_id,
            subject_cn,
            is_main_binary,
            info_plist_bytes,
            code_resources_bytes,
            entitlements_xml,
            p12_path,
            p12_password,
        )?
    };
    fs::write(macho_path, &bytes)
        .map_err(|e| format!("Failed writing signed Mach-O '{}': {e}", macho_path.display()))?;
    Ok(cms_attached)
}

fn is_macho_file(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 4];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    let le = u32::from_le_bytes(buf);
    let be = u32::from_be_bytes(buf);
    le == MH_MAGIC_64 || le == MH_MAGIC || be == FAT_MAGIC || be == FAT_MAGIC_64
}

fn sign_standalone_machos_in_dir(
    bundle_dir: &Path,
    cur: &Path,
    skip_exec: &Path,
    team_id: Option<&str>,
    subject_cn: Option<&str>,
    p12_path: &str,
    p12_password: &str,
    logs: &mut Vec<String>,
) -> usize {
    let Ok(entries) = fs::read_dir(cur) else {
        return 0;
    };
    let mut signed = 0usize;
    let mut items: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    items.sort();
    for p in items {
        if p.is_dir() {
            if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if matches!(ext, "framework" | "appex" | "app") && p != bundle_dir {
                    continue;
                }
            }
            if p.file_name().and_then(|s| s.to_str()) == Some("_CodeSignature") {
                continue;
            }
            signed += sign_standalone_machos_in_dir(
                bundle_dir,
                &p,
                skip_exec,
                team_id,
                subject_cn,
                p12_path,
                p12_password,
                logs,
            );
        } else if p.is_file() && p != skip_exec && is_macho_file(&p) {
            const EMPTY_DYLIB_ENT: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"https://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict></dict></plist>";
            let dylib_ent = if !p12_path.is_empty() {
                Some(EMPTY_DYLIB_ENT)
            } else {
                None
            };
            let ident = p.file_name().and_then(|s| s.to_str()).unwrap_or("dylib");
            if attach_code_signature(
                &p,
                ident,
                team_id,
                subject_cn,
                false,
                None,
                None,
                dylib_ent,
                p12_path,
                p12_password,
            )
            .is_ok()
            {
                signed += 1;
                logs.push(format!(
                    "Signed binary: {}",
                    p.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
    }
    signed
}

#[allow(clippy::too_many_arguments)]
fn sign_bundle_recursive(
    bundle_dir: &Path,
    is_main_app: bool,
    team_id: Option<&str>,
    subject_cn: Option<&str>,
    entitlements_xml: Option<&[u8]>,
    mp_bytes: Option<&[u8]>,
    p12_path: &str,
    p12_password: &str,
    logs: &mut Vec<String>,
) -> Result<(usize, usize, bool), String> {
    let mut nested_signed = 0usize;

    for sub_dir in [
        bundle_dir.to_path_buf(),
        bundle_dir.join("Frameworks"),
        bundle_dir.join("PlugIns"),
        bundle_dir.join("Extensions"),
        bundle_dir.join("Watch"),
    ] {
        if let Ok(entries) = fs::read_dir(&sub_dir) {
            let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
            paths.sort();
            for p in paths {
                if p.is_dir() && p != bundle_dir {
                    if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                        if matches!(ext, "framework" | "appex" | "app") {
                            let stale_mp = p.join("embedded.mobileprovision");
                            if stale_mp.exists() {
                                let _ = fs::remove_file(&stale_mp);
                            }
                            let nested_ent = if ext == "appex" || ext == "app" {
                                if let Some(mp) = mp_bytes {
                                    let _ = fs::write(&stale_mp, mp);
                                }
                                entitlements_xml
                            } else {
                                None
                            };
                            if let Ok((n, _, _)) = sign_bundle_recursive(
                                &p,
                                ext == "app",
                                team_id,
                                subject_cn,
                                nested_ent,
                                mp_bytes,
                                p12_path,
                                p12_password,
                                logs,
                            ) {
                                nested_signed += n + 1;
                            }
                        }
                    }
                }
            }
        }
    }

    let info_plist_path = bundle_dir.join("Info.plist");
    let plist_val = Value::from_file(&info_plist_path).ok();
    let plist_dict = plist_val.as_ref().and_then(|v| v.as_dictionary());
    let default_stem = bundle_dir.file_stem().and_then(|s| s.to_str()).unwrap_or("App");
    let executable_name = plist_dict
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(|v| v.as_string())
        .unwrap_or(default_stem)
        .to_string();
    let bundle_id = plist_dict
        .and_then(|d| d.get("CFBundleIdentifier"))
        .and_then(|v| v.as_string())
        .unwrap_or(default_stem)
        .to_string();
    let exec_path = bundle_dir.join(&executable_name);

    nested_signed += sign_standalone_machos_in_dir(
        bundle_dir,
        bundle_dir,
        &exec_path,
        team_id,
        subject_cn,
        p12_path,
        p12_password,
        logs,
    );

    let code_sig_dir = bundle_dir.join("_CodeSignature");
    if code_sig_dir.exists() {
        let _ = fs::remove_dir_all(&code_sig_dir);
    }
    fs::create_dir_all(&code_sig_dir)
        .map_err(|e| format!("Failed creating _CodeSignature: {e}"))?;
    let (cr_xml, cr_count) = build_code_resources(bundle_dir, &executable_name)?;
    fs::write(code_sig_dir.join("CodeResources"), &cr_xml)
        .map_err(|e| format!("Failed writing CodeResources: {e}"))?;

    let info_plist_bytes = fs::read(&info_plist_path).ok();
    let bundle_entitlements =
        entitlements_xml.map(|ent| adapt_entitlements_for_bundle(ent, &bundle_id, team_id));
    let cms_attached = if exec_path.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755));
        }
        let cms = attach_code_signature(
            &exec_path,
            &bundle_id,
            team_id,
            subject_cn,
            is_main_app,
            info_plist_bytes.as_deref(),
            Some(&cr_xml),
            bundle_entitlements.as_deref(),
            p12_path,
            p12_password,
        )?;
        logs.push(format!(
            "Signed {}: {} (CMS={cms})",
            if is_main_app { "app" } else { "bundle" },
            bundle_dir.file_name().unwrap_or_default().to_string_lossy()
        ));
        cms
    } else {
        false
    };

    Ok((nested_signed, cr_count, cms_attached))
}

pub fn sign_ipa(opts: &SignOptions) -> Result<SignResult, String> {
    let mut logs = Vec::new();
    let work_dir = std::env::temp_dir().join(format!(
        "signapps_work_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = fs::remove_dir_all(&work_dir);

    let ipa_p = Path::new(&opts.ipa_path);
    logs.push(format!("Extracting {}", opts.ipa_path));
    archive::extract_zip(ipa_p, &work_dir)?;

    let res = (|| -> Result<SignResult, String> {
        let payload_dir = work_dir.join("Payload");
        let app_dir = find_app_bundle_dir(&payload_dir)?;
        let info_plist_path = app_dir.join("Info.plist");

        let mut plist_val = Value::from_file(&info_plist_path)
            .map_err(|e| format!("Failed reading Info.plist: {e}"))?;
        let dict = plist_val
            .as_dictionary_mut()
            .ok_or_else(|| "Info.plist root is not a dictionary".to_string())?;

        let executable_name = dict
            .get("CFBundleExecutable")
            .and_then(|v| v.as_string())
            .unwrap_or("")
            .to_string();
        if executable_name.is_empty() {
            return Err("Missing CFBundleExecutable in Info.plist".to_string());
        }

        let orig_name = dict
            .get("CFBundleDisplayName")
            .or_else(|| dict.get("CFBundleName"))
            .and_then(|v| v.as_string())
            .unwrap_or("App")
            .to_string();
        let final_app_name = if opts.app_name.is_empty() {
            orig_name
        } else {
            dict.insert(
                "CFBundleDisplayName".to_string(),
                Value::String(opts.app_name.clone()),
            );
            dict.insert("CFBundleName".to_string(), Value::String(opts.app_name.clone()));
            opts.app_name.clone()
        };

        let orig_bundle_id = dict
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string())
            .unwrap_or("")
            .to_string();
        let final_bundle_id = if opts.bundle_id.is_empty() {
            orig_bundle_id.clone()
        } else {
            dict.insert(
                "CFBundleIdentifier".to_string(),
                Value::String(opts.bundle_id.clone()),
            );
            opts.bundle_id.clone()
        };

        let final_version = if opts.version.is_empty() {
            dict.get("CFBundleShortVersionString")
                .and_then(|v| v.as_string())
                .unwrap_or("1.0")
                .to_string()
        } else {
            dict.insert(
                "CFBundleShortVersionString".to_string(),
                Value::String(opts.version.clone()),
            );
            opts.version.clone()
        };

        plist_val
            .to_file_xml(&info_plist_path)
            .map_err(|e| format!("Failed writing Info.plist: {e}"))?;

        if !opts.bundle_id.is_empty()
            && !orig_bundle_id.is_empty()
            && final_bundle_id != orig_bundle_id
        {
            rewrite_nested_bundle_ids(&app_dir, &orig_bundle_id, &final_bundle_id, &mut logs);
        }

        if opts.inject_signing_assets && !opts.p12_path.is_empty() && !opts.mobileprovision_path.is_empty() {
            let assets_dir = app_dir.join("signing-assets").join("cert");
            fs::create_dir_all(&assets_dir)
                .map_err(|e| format!("Failed creating signing-assets dir: {e}"))?;
            fs::copy(&opts.p12_path, assets_dir.join("cert.p12"))
                .map_err(|e| format!("Failed copying cert.p12 into signing-assets: {e}"))?;
            fs::copy(&opts.mobileprovision_path, assets_dir.join("cert.mobileprovision"))
                .map_err(|e| format!("Failed copying cert.mobileprovision into signing-assets: {e}"))?;
            fs::write(assets_dir.join("cert.txt"), opts.p12_password.as_bytes())
                .map_err(|e| format!("Failed writing cert.txt into signing-assets: {e}"))?;
            logs.push("Injected signing-assets/cert/{cert.p12,cert.mobileprovision,cert.txt}".to_string());
        }

        let mut entitlements_xml: Option<Vec<u8>> = None;
        let mut mp_bytes_buf: Option<Vec<u8>> = None;
        if !opts.mobileprovision_path.is_empty() {
            let mp_bytes = fs::read(&opts.mobileprovision_path)
                .map_err(|e| format!("Failed reading mobileprovision: {e}"))?;
            fs::write(app_dir.join("embedded.mobileprovision"), &mp_bytes)
                .map_err(|e| format!("Failed copying embedded.mobileprovision: {e}"))?;
            logs.push("Embedded mobileprovision & extracted entitlements".to_string());
            if let Ok(ent) = cert::extract_mobileprovision_entitlements_xml(&mp_bytes) {
                entitlements_xml = Some(ent);
            }
            mp_bytes_buf = Some(mp_bytes);
        }

        let exec_path = app_dir.join(&executable_name);
        if let Ok(minfo) = macho::inspect_macho(&exec_path) {
            let _ = minfo.architectures.iter().any(|a| a.cryptid.unwrap_or(0) != 0);
        }

        let mut team_id: Option<String> = None;
        let mut subject_cn: Option<String> = None;
        if !opts.p12_path.is_empty() {
            if let Ok(p12_info) = cert::parse_p12_file(Path::new(&opts.p12_path), &opts.p12_password) {
                if !p12_info.org_unit.is_empty() {
                    team_id = Some(p12_info.org_unit);
                }
                if !p12_info.common_name.is_empty() {
                    subject_cn = Some(p12_info.common_name);
                }
            }
        }
        if team_id.is_none() && !opts.mobileprovision_path.is_empty() {
            if let Ok(mp_info) = cert::parse_mobileprovision_file(Path::new(&opts.mobileprovision_path)) {
                if let Some(first_tid) = mp_info.team_identifiers.first() {
                    if !first_tid.is_empty() {
                        team_id = Some(first_tid.clone());
                    }
                }
            }
        }

        let (fw_signed, cr_count, cms_attached) = sign_bundle_recursive(
            &app_dir,
            true,
            team_id.as_deref(),
            subject_cn.as_deref(),
            entitlements_xml.as_deref(),
            mp_bytes_buf.as_deref(),
            &opts.p12_path,
            &opts.p12_password,
            &mut logs,
        )?;
        logs.push(format!("Generated CodeResources ({cr_count} entries)"));
        logs.push(format!(
            "Attached LC_CODE_SIGNATURE to {executable_name} (CMS={cms_attached})"
        ));

        let out_path = Path::new(&opts.output_ipa_path);
        let repack = archive::repack_zip(&work_dir, out_path, opts.zip_level)?;
        logs.push(format!(
            "Repacked signed IPA ({} bytes) to {}",
            repack.output_bytes, opts.output_ipa_path
        ));

        Ok(SignResult {
            output_ipa_path: opts.output_ipa_path.clone(),
            output_bytes: repack.output_bytes,
            final_app_name,
            final_bundle_id,
            final_version,
            frameworks_signed: fw_signed,
            code_resources_entries: cr_count,
            cms_attached,
            logs,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    res
}
