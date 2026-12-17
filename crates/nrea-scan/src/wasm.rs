use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const HEADER: &[u8; 8] = b"\0asm\x01\0\0\0";
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SECTIONS: usize = 4096;
const MAX_NAME: usize = 1024;
const ORDER: [u8; 13] = [1, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12, 10, 11];

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Metadata {
    pub names: usize,
    pub debug: usize,
    pub references: usize,
}

type Result<T> = std::result::Result<T, &'static str>;

fn byte(reader: &mut impl Read) -> Result<u8> {
    let mut value = [0];
    reader
        .read_exact(&mut value)
        .map_err(|_| "truncated field")?;
    Ok(value[0])
}

fn varuint32(reader: &mut impl Read) -> Result<u32> {
    let mut value = 0;
    for shift in [0, 7, 14, 21, 28] {
        let next = byte(reader)?;
        if shift == 28 && next > 0x0f {
            return Err("invalid unsigned LEB128 length");
        }
        value |= u32::from(next & 0x7f) << shift;
        if next & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err("unterminated length")
}

fn inspect(reader: &mut (impl Read + Seek), size: u64) -> Result<Metadata> {
    if size > MAX_BYTES {
        return Err("module exceeds 256 MiB");
    }
    let mut header = [0; 8];
    reader
        .read_exact(&mut header)
        .map_err(|_| "truncated header")?;
    if &header != HEADER {
        return Err("not a core WebAssembly version 1 module");
    }
    let mut metadata = Metadata::default();
    let mut offset = HEADER.len() as u64;
    let mut remaining = ORDER.as_slice();
    let mut name = [0; MAX_NAME];
    for _ in 0..MAX_SECTIONS {
        if offset == size {
            break;
        }
        let section = byte(reader)?;
        let length = varuint32(reader)?;
        let start = reader
            .stream_position()
            .map_err(|_| "cannot locate payload")?;
        let end = start
            .checked_add(u64::from(length))
            .filter(|&end| end <= size)
            .ok_or("section extends beyond module")?;
        if section == 0 {
            let mut payload = reader.by_ref().take(u64::from(length));
            let name_len = varuint32(&mut payload)? as usize;
            let bytes = name
                .get_mut(..name_len)
                .ok_or("custom section name exceeds 1024 bytes")?;
            payload
                .read_exact(bytes)
                .map_err(|_| "truncated custom section name")?;
            match std::str::from_utf8(bytes).map_err(|_| "invalid custom section name encoding")? {
                "name" => metadata.names += 1,
                "sourceMappingURL" | "external_debug_info" => metadata.references += 1,
                label if label.starts_with(".debug_") || label.starts_with(".zdebug_") => {
                    metadata.debug += 1
                }
                _ => {}
            }
        } else {
            let index = remaining
                .iter()
                .position(|&id| id == section)
                .ok_or("unknown, duplicate or out-of-order section")?;
            remaining = &remaining[index + 1..];
            if length == 0 {
                return Err("empty standard section");
            }
        }
        offset = reader
            .seek(SeekFrom::Start(end))
            .map_err(|_| "cannot skip section")?;
    }
    if offset != size {
        return Err("module exceeds 4096 sections");
    }
    Ok(metadata)
}

pub(crate) fn scan(path: &Path) -> Result<Metadata> {
    let mut file = File::open(path).map_err(|_| "cannot open module")?;
    let info = file.metadata().map_err(|_| "cannot stat module")?;
    if !info.is_file() {
        return Err("not a regular file");
    }
    let metadata = inspect(&mut file, info.len())?;
    if file.metadata().map_err(|_| "cannot recheck module")?.len() != info.len() {
        return Err("module size changed during inspection");
    }
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(body: &[u8]) -> Result<Metadata> {
        let module = [HEADER.as_slice(), body].concat();
        inspect(&mut Cursor::new(&module), module.len() as u64)
    }

    fn custom(label: &str, data: &[u8]) -> Vec<u8> {
        let mut section = vec![0, (1 + label.len() + data.len()) as u8, label.len() as u8];
        section.extend(label.as_bytes());
        section.extend(data);
        section
    }

    #[test]
    fn assemblyscript_release_has_no_tracked_sections() {
        let module = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/js-protect-demo-wasm/release/app.wasm");
        assert_eq!(scan(&module), Ok(Metadata::default()));
    }

    #[test]
    fn only_section_names_count_and_duplicates_are_aggregated() {
        let body = [
            custom("name", b"sourceMappingURL"),
            custom("producers", b".debug_info"),
            custom("name", b""),
            custom(".debug_line", b""),
            custom(".zdebug_info", b""),
            custom("external_debug_info", b""),
            custom("sourceMappingURL", b""),
        ]
        .concat();
        assert_eq!(
            parse(&body),
            Ok(Metadata {
                names: 2,
                debug: 2,
                references: 2
            })
        );
    }

    #[test]
    fn bounded_unsigned_lengths_accept_padding_but_not_overflow() {
        assert_eq!(varuint32(&mut &[255, 255, 255, 255, 15][..]), Ok(u32::MAX));
        assert_eq!(
            parse(&[0, 0x81, 0x80, 0x80, 0x80, 0, 0]),
            Ok(Metadata::default())
        );
        for body in [
            &[0, 0x80][..],
            &[0, 128, 128, 128, 128, 16],
            &[0, 128, 128, 128, 128, 128, 0],
            &[0, 255, 255, 255, 255, 15],
            &[0, 2, 1, 255],
            &[0, 0],
            &[0, 1, 4, 0, 1, 0],
            &[0, 1, 0x80, 0, 1, 0],
            &[0, 2, 0x81, 8],
        ] {
            assert!(parse(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn framing_and_limits_fail_closed() {
        assert!(inspect(&mut Cursor::new(b"\0asm\x0d\0\x01\0"), 8).is_err());
        assert!(inspect(&mut Cursor::new(HEADER), MAX_BYTES + 1).is_err());
        assert!(inspect(&mut Cursor::new(b""), 0).is_err());
        assert!(parse(&[1, 1, 0, 0, 1, 0, 1, 1, 0]).is_err());
        assert!(parse(&[2, 1, 0, 1, 1, 0]).is_err());
        assert!(parse(&[14, 1, 0]).is_err());
        assert!(parse(&[10, 0]).is_err());
        assert!(parse(&[5, 1, 0, 13, 1, 0, 6, 1, 0, 12, 1, 0, 10, 1, 0]).is_ok());
        assert!(parse(&[0, 1, 0].repeat(MAX_SECTIONS)).is_ok());
        assert!(parse(&[0, 1, 0].repeat(MAX_SECTIONS + 1)).is_err());
    }
}
