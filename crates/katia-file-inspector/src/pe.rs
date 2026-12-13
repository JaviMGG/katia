//! PE (Windows) static parsing with `goblin::pe`. Headers, sections with entropy, imports, and the
//! presence of the certificate table. Signature validity is NOT checked.

use chrono::{TimeZone, Utc};
use goblin::pe::PE;

use crate::binary::{
    ImportedLibrary, MAX_IMPORTED_SYMBOLS, MAX_SECTIONS, ParseError, PeInfo, SectionInfo,
    SignatureInfo, section_entropy,
};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Parses a PE image from `bytes` (the whole file).
pub fn parse_pe(bytes: &[u8]) -> Result<PeInfo, ParseError> {
    let pe = PE::parse(bytes).map_err(|_| ParseError("cabecera PE no válida".into()))?;

    let machine = goblin::pe::header::machine_to_str(pe.header.coff_header.machine).to_string();
    let compile_time = Utc
        .timestamp_opt(i64::from(pe.header.coff_header.time_date_stamp), 0)
        .single();

    let sections: Vec<SectionInfo> = pe
        .sections
        .iter()
        .take(MAX_SECTIONS)
        .map(|section| {
            let name = section.real_name.clone().unwrap_or_else(|| {
                let raw: Vec<u8> = section
                    .name
                    .iter()
                    .copied()
                    .take_while(|b| *b != 0)
                    .collect();
                String::from_utf8_lossy(&raw).into_owned()
            });
            let entropy = section_entropy(
                bytes,
                u64::from(section.pointer_to_raw_data),
                u64::from(section.size_of_raw_data),
            )
            .map_or(0.0, |(_, value)| value);
            SectionInfo {
                name,
                raw_offset: u64::from(section.pointer_to_raw_data),
                raw_size: u64::from(section.size_of_raw_data),
                virtual_size: u64::from(section.virtual_size),
                entropy,
                executable: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
                writable: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            }
        })
        .collect();

    let (imports, imports_truncated) = group_imports(&pe);

    let signature = signature_info(&pe);

    Ok(PeInfo {
        machine,
        is_64bit: pe.is_64,
        is_dll: pe.is_lib,
        compile_time,
        entry_point_rva: u64::from(pe.entry),
        sections,
        imports,
        imports_truncated,
        signature,
    })
}

fn group_imports(pe: &PE<'_>) -> (Vec<ImportedLibrary>, bool) {
    let mut groups: Vec<ImportedLibrary> = Vec::new();
    let mut truncated = false;
    for (total, import) in pe.imports.iter().enumerate() {
        if total >= MAX_IMPORTED_SYMBOLS {
            truncated = true;
            break;
        }
        let function = if import.name.is_empty() {
            format!("ordinal {}", import.ordinal)
        } else {
            import.name.to_string()
        };
        match groups.iter_mut().find(|group| group.library == import.dll) {
            Some(group) => group.functions.push(function),
            None => groups.push(ImportedLibrary {
                library: import.dll.to_string(),
                functions: vec![function],
            }),
        }
    }
    (groups, truncated)
}

fn signature_info(pe: &PE<'_>) -> SignatureInfo {
    let directory = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|optional| optional.data_directories.get_certificate_table())
        .copied();
    let note = "Solo se comprueba la presencia de la tabla de certificados. \
                La validez de la firma no se ha verificado."
        .to_string();
    match directory {
        Some(dd) if dd.virtual_address != 0 && dd.size != 0 => SignatureInfo {
            present: true,
            size_bytes: Some(u64::from(dd.size)),
            verified: false,
            note,
        },
        _ => SignatureInfo {
            present: false,
            size_bytes: None,
            verified: false,
            note,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal PE32+ image with one executable section and no imports.
    fn minimal_pe() -> Vec<u8> {
        let mut data = vec![0u8; 0x400];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let nt = 0x80;
        data[nt..nt + 4].copy_from_slice(b"PE\0\0");
        // COFF header
        let coff = nt + 4;
        data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
        data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // one section
        data[coff + 4..coff + 8].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        data[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE | LARGE_ADDRESS
        // Optional header (PE32+). Offsets per the PE specification.
        let opt = coff + 20;
        data[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // Magic
        data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        data[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
        data[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        data[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        data[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        data[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        data[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // Section table
        let sect = opt + 240;
        data[sect..sect + 8].copy_from_slice(b".text\0\0\0");
        data[sect + 8..sect + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
        data[sect + 12..sect + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        data[sect + 16..sect + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        data[sect + 20..sect + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        data[sect + 36..sect + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
        for (i, byte) in data[0x200..0x400].iter_mut().enumerate() {
            *byte = (i % 7) as u8;
        }
        data
    }

    #[test]
    fn parses_minimal_pe_and_reports_unverified_signature() {
        let data = minimal_pe();
        let info = parse_pe(&data).expect("minimal PE parses");
        assert_eq!(info.machine, "X86_64");
        assert!(info.is_64bit);
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].name, ".text");
        assert!(info.sections[0].executable);
        assert!(!info.sections[0].writable);
        assert!(info.sections[0].entropy > 0.0);
        assert!(!info.signature.present);
        assert!(!info.signature.verified);
    }

    #[test]
    fn truncated_pe_is_an_error_not_a_panic() {
        let data = minimal_pe();
        for cut in [0usize, 2, 0x40, 0x84, 0x100, 0x200] {
            let _ = parse_pe(&data[..cut]);
        }
    }
}
