use std::fs::{self, File};
use std::io;
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub struct RepackResult {
    pub output_bytes: u64,
}

pub fn extract_zip(zip_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = File::open(zip_path)
        .map_err(|e| format!("Failed opening zip '{}': {e}", zip_path.display()))?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("Invalid zip '{}': {e}", zip_path.display()))?;

    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", dest_dir.display()))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading zip entry {i}: {e}"))?;
        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        let out_path = dest_dir.join(&rel_path);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("Failed creating dir '{}': {e}", out_path.display()))?;
            continue;
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating parent '{}': {e}", parent.display()))?;
        }

        #[cfg(unix)]
        {
            if let Some(mode) = entry.unix_mode() {
                if (mode & 0o170000) == 0o120000 {
                    let mut target = String::new();
                    if io::Read::read_to_string(&mut entry, &mut target).is_ok() {
                        let _ = fs::remove_file(&out_path);
                        let _ = std::os::unix::fs::symlink(target, &out_path);
                        continue;
                    }
                }
            }
        }

        let mut outfile = File::create(&out_path)
            .map_err(|e| format!("Failed creating '{}': {e}", out_path.display()))?;
        io::copy(&mut entry, &mut outfile)
            .map_err(|e| format!("Failed extracting '{}': {e}", out_path.display()))?;

        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let perm = mode & 0o7777;
            if perm != 0 {
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(perm));
            }
        }
    }
    Ok(())
}

fn add_dir_to_zip<W: io::Write + io::Seek>(
    zip: &mut ZipWriter<W>,
    base_dir: &Path,
    cur_dir: &Path,
    level: i64,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(cur_dir)
        .map_err(|e| format!("Failed reading '{}': {e}", cur_dir.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();

    for path in entries {
        let rel = path
            .strip_prefix(base_dir)
            .map_err(|e| format!("Strip prefix error: {e}"))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed stat '{}': {e}", path.display()))?;

        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&path)
                    .map_err(|e| format!("Failed read_link '{}': {e}", path.display()))?;
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .unix_permissions(0o120777);
                zip.start_file(&rel_str, opts)
                    .map_err(|e| format!("Zip start_file symlink '{rel_str}': {e}"))?;
                io::Write::write_all(zip, target.to_string_lossy().as_bytes())
                    .map_err(|e| format!("Zip write symlink '{rel_str}': {e}"))?;
            }
        } else if meta.is_dir() {
            let dir_name = format!("{rel_str}/");
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .unix_permissions(0o755);
            zip.add_directory(&dir_name, opts)
                .map_err(|e| format!("Zip add_directory '{dir_name}': {e}"))?;
            add_dir_to_zip(zip, base_dir, &path, level)?;
        } else {
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            };
            #[cfg(not(unix))]
            let mode = 0o644;

            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(level))
                .unix_permissions(mode);
            zip.start_file(&rel_str, opts)
                .map_err(|e| format!("Zip start_file '{rel_str}': {e}"))?;
            let mut f = File::open(&path)
                .map_err(|e| format!("Failed opening '{}': {e}", path.display()))?;
            io::copy(&mut f, zip)
                .map_err(|e| format!("Zip copy '{rel_str}': {e}"))?;
        }
    }
    Ok(())
}

pub fn repack_zip(src_dir: &Path, out_path: &Path, zip_level: i32) -> Result<RepackResult, String> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating output parent '{}': {e}", parent.display()))?;
    }
    let file = File::create(out_path)
        .map_err(|e| format!("Failed creating output ipa '{}': {e}", out_path.display()))?;
    let level = zip_level.clamp(1, 9) as i64;
    let mut zip = ZipWriter::new(file);
    add_dir_to_zip(&mut zip, src_dir, src_dir, level)?;
    let finished = zip
        .finish()
        .map_err(|e| format!("Failed finalizing zip: {e}"))?;
    let meta = finished
        .metadata()
        .map_err(|e| format!("Failed stat output ipa: {e}"))?;
    Ok(RepackResult {
        output_bytes: meta.len(),
    })
}
