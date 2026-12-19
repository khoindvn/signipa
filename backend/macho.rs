use goblin::mach::constants::cputype::CPU_TYPE_ARM64;
use goblin::mach::load_command::CommandVariant;
use goblin::mach::{Mach, MachO};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ArchInfo {
    pub cryptid: Option<u32>,
    pub dylibs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MachoInfo {
    pub architectures: Vec<ArchInfo>,
}

fn inspect_single(macho: &MachO<'_>) -> ArchInfo {
    let mut cryptid = None;
    let mut dylibs = Vec::new();
    for lc in &macho.load_commands {
        match lc.command {
            CommandVariant::EncryptionInfo32(e) => cryptid = Some(e.cryptid),
            CommandVariant::EncryptionInfo64(e) => cryptid = Some(e.cryptid),
            CommandVariant::LoadDylib(d)
            | CommandVariant::LoadWeakDylib(d)
            | CommandVariant::ReexportDylib(d)
            | CommandVariant::LazyLoadDylib(d) => {
                if let Some(name) = macho.libs.iter().find(|l| !l.is_empty() && d.dylib.name > 0) {
                    let _ = name;
                }
            }
            _ => {}
        }
    }
    for lib in &macho.libs {
        if !lib.is_empty() && *lib != "self" {
            dylibs.push((*lib).to_string());
        }
    }
    let _ = CPU_TYPE_ARM64;
    ArchInfo { cryptid, dylibs }
}

pub fn inspect_macho(path: &Path) -> Result<MachoInfo, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("Failed reading Mach-O '{}': {e}", path.display()))?;
    let parsed = Mach::parse(&bytes).map_err(|e| format!("Mach-O parse error: {e}"))?;
    let architectures = match parsed {
        Mach::Binary(m) => vec![inspect_single(&m)],
        Mach::Fat(fat) => {
            let mut out = Vec::new();
            for i in 0..fat.narches {
                if let Ok(goblin::mach::SingleArch::MachO(m)) = fat.get(i) {
                    out.push(inspect_single(&m));
                }
            }
            out
        }
    };
    Ok(MachoInfo { architectures })
}
