mod archive;
mod cert;
mod macho;
mod signing;

use std::env;
use std::process;

fn main() {
    let mut args = env::args().skip(1);
    let mut opts = signing::SignOptions {
        ipa_path: String::new(),
        output_ipa_path: String::new(),
        p12_path: String::new(),
        p12_password: String::new(),
        mobileprovision_path: String::new(),
        app_name: String::new(),
        bundle_id: String::new(),
        version: String::new(),
        inject_signing_assets: false,
        zip_level: 9,
    };

    while let Some(arg) = args.next() {
        let mut val = || -> String {
            args.next().unwrap_or_else(|| {
                eprintln!("Missing value for {arg}");
                process::exit(2);
            })
        };
        match arg.as_str() {
            "--ipa" => opts.ipa_path = val(),
            "--output" | "-o" => opts.output_ipa_path = val(),
            "--p12" | "-k" => opts.p12_path = val(),
            "--password" | "-p" => opts.p12_password = val(),
            "--mobileprovision" | "-m" => opts.mobileprovision_path = val(),
            "--name" | "-n" => opts.app_name = val(),
            "--bundle-id" | "-b" => opts.bundle_id = val(),
            "--version" | "-r" => opts.version = val(),
            "--zip-level" | "-z" => {
                opts.zip_level = val().parse::<i32>().unwrap_or(9);
            }
            "--inject-assets" => opts.inject_signing_assets = true,
            other => {
                eprintln!("Unknown argument: {other}");
                process::exit(2);
            }
        }
    }

    if opts.ipa_path.is_empty()
        || opts.output_ipa_path.is_empty()
        || opts.p12_path.is_empty()
        || opts.mobileprovision_path.is_empty()
    {
        eprintln!("Usage: sign-cli --ipa <in> --output <out> -k <p12> -p <pwd> -m <prov> [-b <bid>] [-n <name>] [-z <level>]");
        process::exit(2);
    }

    match signing::sign_ipa(&opts) {
        Ok(res) => {
            println!(
                "Signed OK: {} ({} bytes, fw={}, cr={}, cms={})",
                res.final_bundle_id, res.output_bytes, res.frameworks_signed, res.code_resources_entries, res.cms_attached
            );
        }
        Err(e) => {
            eprintln!("Sign failed: {e}");
            process::exit(1);
        }
    }
}
