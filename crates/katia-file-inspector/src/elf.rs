//! ELF (Linux and other Unix) static parsing with `goblin::elf`. Headers, sections with entropy,
//! needed libraries, undefined dynamic symbols (imports) and the interpreter path.

use goblin::elf::Elf;

use crate::binary::{
    ElfInfo, MAX_IMPORTED_SYMBOLS, MAX_SECTIONS, ParseError, SectionInfo, section_entropy,
};

/// Section type for sections without file data.
const SHT_NOBITS: u32 = 8;
const SHF_WRITE: u64 = 0x1;
const SHF_EXECINSTR: u64 = 0x4;

/// Parses an ELF image from `bytes` (the whole file).
pub fn parse_elf(bytes: &[u8]) -> Result<ElfInfo, ParseError> {
    let elf = Elf::parse(bytes).map_err(|_| ParseError("cabecera ELF no válida".into()))?;

    let sections: Vec<SectionInfo> = elf
        .section_headers
        .iter()
        .take(MAX_SECTIONS)
        .map(|header| {
            let name = elf
                .shdr_strtab
                .get_at(header.sh_name)
                .unwrap_or_default()
                .to_string();
            let has_data = header.sh_type != SHT_NOBITS;
            let entropy = if has_data {
                section_entropy(bytes, header.sh_offset, header.sh_size).map_or(0.0, |(_, v)| v)
            } else {
                0.0
            };
            SectionInfo {
                name,
                raw_offset: header.sh_offset,
                raw_size: if has_data { header.sh_size } else { 0 },
                virtual_size: header.sh_size,
                entropy,
                executable: header.sh_flags & SHF_EXECINSTR != 0,
                writable: header.sh_flags & SHF_WRITE != 0,
            }
        })
        .collect();

    let mut imported_symbols = Vec::new();
    let mut imports_truncated = false;
    for symbol in elf.dynsyms.iter() {
        if !symbol.is_import() {
            continue;
        }
        if imported_symbols.len() >= MAX_IMPORTED_SYMBOLS {
            imports_truncated = true;
            break;
        }
        match elf.dynstrtab.get_at(symbol.st_name) {
            Some(name) if !name.is_empty() => imported_symbols.push(name.to_string()),
            _ => {}
        }
    }

    Ok(ElfInfo {
        class: if elf.is_64 { "ELF64" } else { "ELF32" }.to_string(),
        little_endian: elf.little_endian,
        object_type: goblin::elf::header::et_to_str(elf.header.e_type).to_string(),
        machine: goblin::elf::header::machine_to_str(elf.header.e_machine).to_string(),
        entry_point: elf.entry,
        interpreter: elf.interpreter.map(str::to_string),
        sections,
        needed_libraries: elf.libraries.iter().map(|lib| (*lib).to_string()).collect(),
        imported_symbols,
        imports_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_elf_is_error_not_panic() {
        let mut header = vec![0u8; 64];
        header[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        header[4] = 2; // 64-bit
        header[5] = 1; // little endian
        header[6] = 1; // version
        for cut in [0usize, 4, 16, 40, 63] {
            assert!(parse_elf(&header[..cut]).is_err());
        }
        // Section table offset pointing far past the end must not panic.
        header[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        header[0x3C..0x3E].copy_from_slice(&5u16.to_le_bytes());
        let _ = parse_elf(&header);
    }

    #[test]
    fn parses_the_running_test_binary() {
        // A real ELF produced by the toolchain, always present while the tests run.
        let exe = std::env::current_exe().expect("current exe");
        let bytes = std::fs::read(&exe).expect("read test binary");
        let info = parse_elf(&bytes).expect("real ELF parses");
        assert!(info.class == "ELF64" || info.class == "ELF32");
        assert!(
            info.sections
                .iter()
                .any(|s| s.name == ".text" && s.executable)
        );
        assert!(!info.imported_symbols.is_empty());
    }
}
