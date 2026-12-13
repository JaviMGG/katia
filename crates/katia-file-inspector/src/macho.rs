//! Mach-O (macOS) static parsing with `goblin::mach`. Universal (fat) files are listed per slice and
//! the first Mach-O slice is parsed in detail. Code signature presence is reported; validity is not.

use goblin::mach::load_command::CommandVariant;
use goblin::mach::{Mach, MachO, SingleArch};

use crate::binary::{
    MAX_IMPORTED_SYMBOLS, MAX_SECTIONS, MachOArch, MachOInfo, ParseError, SectionInfo,
};

const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

/// Parses a Mach-O or universal binary from `bytes` (the whole file).
pub fn parse_macho(bytes: &[u8]) -> Result<MachOInfo, ParseError> {
    let parsed = Mach::parse(bytes).map_err(|_| ParseError("cabecera Mach-O no válida".into()))?;
    match parsed {
        Mach::Binary(macho) => describe_slice(&macho, false, Vec::new()),
        Mach::Fat(multi) => {
            let arches = multi
                .arches()
                .map_err(|_| ParseError("tabla de arquitecturas Mach-O no válida".into()))?;
            let listing: Vec<MachOArch> = arches
                .iter()
                .take(MAX_SECTIONS)
                .map(|arch| MachOArch {
                    cpu: cpu_name(arch.cputype).to_string(),
                    offset: u64::from(arch.offset),
                    size: u64::from(arch.size),
                })
                .collect();
            let first = (0..arches.len())
                .find_map(|index| match multi.get(index) {
                    Ok(SingleArch::MachO(macho)) => Some(Ok(macho)),
                    Ok(SingleArch::Archive(_)) => None,
                    Err(_) => Some(Err(())),
                })
                .ok_or_else(|| ParseError("universal sin slices Mach-O".into()))?
                .map_err(|_| ParseError("slice Mach-O no válida".into()))?;
            describe_slice(&first, true, listing)
        }
    }
}

fn describe_slice(
    macho: &MachO<'_>,
    is_fat: bool,
    architectures: Vec<MachOArch>,
) -> Result<MachOInfo, ParseError> {
    let mut sections = Vec::new();
    'segments: for segment in macho.segments.sections() {
        for item in segment {
            let Ok((section, data)) = item else {
                continue;
            };
            if sections.len() >= MAX_SECTIONS {
                break 'segments;
            }
            let name = section
                .name()
                .map(str::to_string)
                .unwrap_or_else(|_| "?".to_string());
            let entropy = crate::util::shannon_entropy(data);
            sections.push(SectionInfo {
                name,
                raw_offset: u64::from(section.offset),
                raw_size: data.len() as u64,
                virtual_size: section.size,
                entropy,
                executable: section.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)
                    != 0,
                writable: false,
            });
        }
    }

    let (imported_symbols, imports_truncated) = match macho.imports() {
        Ok(imports) => {
            let truncated = imports.len() > MAX_IMPORTED_SYMBOLS;
            let names = imports
                .iter()
                .take(MAX_IMPORTED_SYMBOLS)
                .map(|import| import.name.to_string())
                .collect();
            (names, truncated)
        }
        Err(_) => (Vec::new(), false),
    };

    let code_signature_present = macho
        .load_commands
        .iter()
        .any(|command| matches!(command.command, CommandVariant::CodeSignature(_)));

    Ok(MachOInfo {
        is_fat,
        architectures,
        cpu: cpu_name(macho.header.cputype).to_string(),
        is_64bit: macho.is_64,
        file_type: filetype_name(macho.header.filetype).to_string(),
        sections,
        linked_libraries: macho.libs.iter().map(|lib| (*lib).to_string()).collect(),
        imported_symbols,
        imports_truncated,
        code_signature_present,
    })
}

fn cpu_name(cputype: u32) -> &'static str {
    const ABI64: u32 = 0x0100_0000;
    match cputype {
        7 => "x86",
        c if c == 7 | ABI64 => "x86_64",
        12 => "arm",
        c if c == 12 | ABI64 => "arm64",
        18 => "powerpc",
        _ => "desconocida",
    }
}

fn filetype_name(filetype: u32) -> &'static str {
    match filetype {
        1 => "MH_OBJECT",
        2 => "MH_EXECUTE",
        3 => "MH_FVMLIB",
        4 => "MH_CORE",
        5 => "MH_PRELOAD",
        6 => "MH_DYLIB",
        7 => "MH_DYLINKER",
        8 => "MH_BUNDLE",
        9 => "MH_DYLIB_STUB",
        10 => "MH_DSYM",
        11 => "MH_KEXT_BUNDLE",
        _ => "desconocido",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_macho_is_error_not_panic() {
        let mut header = vec![0u8; 32];
        header[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        header[4..8].copy_from_slice(&(7u32 | 0x0100_0000).to_le_bytes());
        header[12..16].copy_from_slice(&2u32.to_le_bytes());
        header[16..20].copy_from_slice(&5u32.to_le_bytes()); // ncmds claims more than exist
        for cut in [0usize, 4, 16, 28, 31] {
            let _ = parse_macho(&header[..cut]);
        }
        let _ = parse_macho(&header);
    }
}
