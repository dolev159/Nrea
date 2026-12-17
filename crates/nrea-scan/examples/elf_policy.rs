use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

const MAX_BYTES: u64 = 64 << 20;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6fff_fffb;

#[derive(Debug, PartialEq)]
struct Indicators {
    nonexec_stack: bool,
    relro_segment: bool,
    bind_now: bool,
    writable_executable_load: bool,
}

impl Indicators {
    fn passes(&self) -> bool {
        self.nonexec_stack && self.relro_segment && self.bind_now && !self.writable_executable_load
    }
}

fn field<const SIZE: usize>(record: &[u8], offset: usize) -> Option<[u8; SIZE]> {
    record
        .get(offset..offset.checked_add(SIZE)?)?
        .try_into()
        .ok()
}

fn extent(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = usize::try_from(offset.checked_add(size)?).ok()?;
    data.get(usize::try_from(offset).ok()?..end)
}

fn binding(table: &[u8]) -> Option<bool> {
    let (entries, remainder) = table.as_chunks::<16>();
    if table.len() > 65536 || !remainder.is_empty() {
        return None;
    }
    let mut now = false;
    let mut seen = [false; 3];
    for entry in entries {
        let tag = u64::from_le_bytes(field(entry, 0)?);
        let value = u64::from_le_bytes(field(entry, 8)?);
        let (index, enabled) = match tag {
            0 => return Some(now),
            DT_BIND_NOW => (0, true),
            DT_FLAGS => (1, value & 8 != 0),
            DT_FLAGS_1 => (2, value & 1 != 0),
            _ => continue,
        };
        if seen[index] {
            return None;
        }
        seen[index] = true;
        now |= enabled;
    }
    None
}

fn inspect(data: &[u8]) -> Option<Indicators> {
    if data.get(..7)? != b"\x7fELF\x02\x01\x01"
        || !matches!(u16::from_le_bytes(field(data, 16)?), 2 | 3)
        || !matches!(u16::from_le_bytes(field(data, 18)?), 62 | 183)
        || u32::from_le_bytes(field(data, 20)?) != 1
        || u16::from_le_bytes(field(data, 52)?) != 64
        || u16::from_le_bytes(field(data, 54)?) != 56
    {
        return None;
    }
    let offset = u64::from_le_bytes(field(data, 32)?);
    let count = u16::from_le_bytes(field(data, 56)?);
    if offset < 64 || !(1..=1024).contains(&count) {
        return None;
    }
    let headers = extent(data, offset, u64::from(count) * 56)?;
    let mut stack = None;
    let mut relro = None;
    let mut bind_now = None;
    let mut load = false;
    let mut writable_executable_load = false;
    for header in headers.as_chunks::<56>().0 {
        let kind = u32::from_le_bytes(field(header, 0)?);
        let flags = u32::from_le_bytes(field(header, 4)?);
        let start = u64::from_le_bytes(field(header, 8)?);
        let size = u64::from_le_bytes(field(header, 32)?);
        let memory = u64::from_le_bytes(field(header, 40)?);
        match kind {
            PT_LOAD => {
                extent(data, start, size)?;
                if size > memory {
                    return None;
                }
                load |= size > 0;
                writable_executable_load |= memory > 0 && flags & 3 == 3;
            }
            PT_DYNAMIC if bind_now.is_none() && size <= memory => {
                bind_now = Some(binding(extent(data, start, size)?)?);
            }
            PT_GNU_RELRO if relro.is_none() && size <= memory => {
                extent(data, start, size)?;
                relro = Some(memory > 0);
            }
            PT_GNU_STACK if stack.is_none() => stack = Some(flags & 1 == 0),
            PT_DYNAMIC | PT_GNU_RELRO | PT_GNU_STACK => return None,
            _ => {}
        }
    }
    if !load {
        return None;
    }
    Some(Indicators {
        nonexec_stack: stack.unwrap_or(false),
        relro_segment: relro.unwrap_or(false),
        bind_now: bind_now?,
        writable_executable_load,
    })
}

fn check(path: &Path) -> Option<Indicators> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return None;
    }
    let mut data = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() as u64 != metadata.len() {
        return None;
    }
    inspect(&data)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let report = match (args.next(), args.next()) {
        (Some(file), None) => check(Path::new(&file)),
        _ => None,
    };
    let Some(report) = report else {
        println!(r#"{{"status":"incomplete"}}"#);
        return ExitCode::from(2);
    };
    let status = if report.passes() { "pass" } else { "findings" };
    println!(
        r#"{{"status":"{}","nonexec_stack":{},"relro_segment":{},"bind_now":{},"writable_executable_load":{}}}"#,
        status,
        report.nonexec_stack,
        report.relro_segment,
        report.bind_now,
        report.writable_executable_load
    );
    ExitCode::from(u8::from(!report.passes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Vec<u8> {
        let mut data = vec![0; 320];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[16] = 3;
        data[18] = 62;
        data[20] = 1;
        data[32] = 64;
        data[52] = 64;
        data[54] = 56;
        data[56] = 4;
        for (index, kind) in [PT_LOAD, PT_GNU_STACK, PT_GNU_RELRO, PT_DYNAMIC]
            .iter()
            .enumerate()
        {
            let start = 64 + index * 56;
            data[start..start + 4].copy_from_slice(&kind.to_le_bytes());
            data[start + 4] = 6;
            data[start + 8..start + 16].copy_from_slice(&288u64.to_le_bytes());
            data[start + 32] = 32;
            data[start + 40] = 32;
        }
        data[288] = 24;
        data
    }

    #[test]
    fn accepts_each_binding_indicator_and_ignores_unrelated_flags() {
        for (tag, value, expected) in [
            (DT_BIND_NOW, 0, true),
            (DT_FLAGS, 8, true),
            (DT_FLAGS_1, 1, true),
            (DT_FLAGS, 1, false),
            (DT_FLAGS_1, 8, false),
            (0, 0, false),
        ] {
            let mut data = image();
            data[288..296].copy_from_slice(&tag.to_le_bytes());
            data[296] = value;
            assert_eq!(inspect(&data).unwrap().passes(), expected);
        }
    }

    #[test]
    fn checks_indicators_independently() {
        for (offset, value) in [(68, 7), (124, 7), (120, 0), (176, 0)] {
            let mut data = image();
            data[offset] = value;
            let result = inspect(&data).unwrap();
            assert!(!result.passes());
            assert_eq!(result.writable_executable_load, offset == 68);
            assert_eq!(result.nonexec_stack, offset != 124 && offset != 120);
            assert_eq!(result.relro_segment, offset != 176);
        }
    }

    #[test]
    fn rejects_truncation_and_bad_ranges() {
        let valid = image();
        assert!(inspect(&valid).unwrap().passes());
        for length in 0..valid.len() {
            assert_eq!(inspect(&valid[..length]), None);
        }
        for offset in [32, 72, 96, 184, 240, 264] {
            let mut data = image();
            data[offset..offset + 8].fill(255);
            assert_eq!(inspect(&data), None);
        }
    }

    #[test]
    fn rejects_unsupported_headers_or_missing_dynamic_metadata() {
        for (offset, value) in [
            (0, 0),
            (4, 1),
            (5, 2),
            (16, 1),
            (18, 0),
            (52, 0),
            (54, 0),
            (57, 5),
            (64, 0),
            (232, 0),
            (264, 31),
            (304, 1),
        ] {
            let mut data = image();
            data[offset] = value;
            assert_eq!(inspect(&data), None, "offset {offset}");
        }
    }

    #[test]
    fn rejects_duplicate_or_excessive_records() {
        let mut data = image();
        data[176..180].copy_from_slice(&PT_GNU_STACK.to_le_bytes());
        assert_eq!(inspect(&data), None);
        let mut table = [0; 48];
        table[0] = 30;
        table[16] = 30;
        assert_eq!(binding(&table), None);
        assert_eq!(binding(&vec![0; 65552]), None);
    }

    #[test]
    fn real_stripped_fixture_has_expected_indicators() {
        let data = include_bytes!(
            "../../../fixtures/native-audit-demo/release/stripped/linux/native-audit-stripped.elf"
        );
        assert!(inspect(data).unwrap().passes());
    }
}
