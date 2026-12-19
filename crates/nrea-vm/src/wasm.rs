//! WASM subset lifter: virtualizes small i32/i64 modules into NREA bytecode.
//!
//! Supported: type/function/export/memory/code/data sections, i32 and i64
//! const/arithmetic/bitwise/comparison, linear memory load/store, if/else/end,
//! return, call, drop, nop.

use crate::ir::{Function, Inst, Program};
use crate::opcode::{MAX_SCRATCH_BYTES, WASM_PAGE_BYTES};

const WASM_MAGIC: &[u8] = b"\0asm";
const I32: u8 = 0x7f;
const I64: u8 = 0x7e;

#[derive(Clone)]
struct FuncType {
    params: Vec<u8>,
    results: Vec<u8>,
}

pub fn compile_wasm(bytes: &[u8]) -> Result<Program, String> {
    if bytes.len() < 8 || &bytes[..4] != WASM_MAGIC {
        return Err("not a WASM module".into());
    }
    if bytes[4..8] != [1, 0, 0, 0] {
        return Err("unsupported WASM version".into());
    }
    let mut i = 8usize;
    let mut types: Vec<FuncType> = Vec::new();
    let mut func_types: Vec<u32> = Vec::new();
    let mut exports: Vec<(String, u32)> = Vec::new();
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let mut memory_pages: Option<u32> = None;
    let mut data_segments: Vec<(u32, Vec<u8>)> = Vec::new();
    while i < bytes.len() {
        let id = bytes[i];
        i += 1;
        let (size, next) = read_u32(bytes, i)?;
        i = next;
        let end = i
            .checked_add(size as usize)
            .ok_or("WASM section overflow")?;
        if end > bytes.len() {
            return Err("truncated WASM section".into());
        }
        let section = &bytes[i..end];
        match id {
            1 => types = parse_types(section)?,
            3 => func_types = parse_funcs(section)?,
            5 => memory_pages = Some(parse_memory(section)?),
            7 => exports = parse_exports(section)?,
            10 => bodies = parse_code(section)?,
            11 => data_segments = parse_data(section)?,
            0 | 2 | 4 | 6 | 8 | 9 | 12 => {}
            other => return Err(format!("unsupported WASM section {other}")),
        }
        i = end;
    }
    if func_types.len() != bodies.len() {
        return Err("WASM function/code count mismatch".into());
    }
    let mut memory = if let Some(pages) = memory_pages {
        let bytes_len = (pages as usize)
            .checked_mul(WASM_PAGE_BYTES)
            .ok_or("WASM memory size overflow")?;
        if bytes_len > MAX_SCRATCH_BYTES {
            return Err("WASM memory exceeds the VM scratch limit".into());
        }
        vec![0u8; bytes_len.max(1)]
    } else if !data_segments.is_empty() {
        return Err("WASM data section requires a memory section".into());
    } else {
        Vec::new()
    };
    for (offset, payload) in data_segments {
        let start = offset as usize;
        let end = start
            .checked_add(payload.len())
            .ok_or("WASM data segment overflow")?;
        if end > memory.len() {
            return Err("WASM data segment out of bounds".into());
        }
        memory[start..end].copy_from_slice(&payload);
    }
    let mut functions = Vec::new();
    for (fi, body) in bodies.iter().enumerate() {
        let ty = *func_types.get(fi).ok_or("missing function type")? as usize;
        let sig = types.get(ty).ok_or("WASM type index out of range")?;
        if sig.results.len() != 1 {
            return Err("WASM virtualizer requires functions that return one value".into());
        }
        if sig.params.len() > 16 {
            return Err("too many WASM parameters".into());
        }
        let name = exports
            .iter()
            .find(|(_, idx)| *idx as usize == fi)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| format!("wasm_{fi}"));
        functions.push(lift_function(&name, sig, body)?);
    }
    if functions.is_empty() {
        return Err("WASM module has no functions".into());
    }
    Ok(Program {
        functions,
        strings: Vec::new(),
        dispatch_tables: Vec::new(),
        memory,
    })
}

fn parse_types(section: &[u8]) -> Result<Vec<FuncType>, String> {
    let (count, mut i) = read_u32(section, 0)?;
    let mut out = Vec::new();
    for _ in 0..count {
        if section.get(i) != Some(&0x60) {
            return Err("WASM type is not a function".into());
        }
        i += 1;
        let (pc, n) = read_u32(section, i)?;
        i = n;
        let mut params = Vec::new();
        for _ in 0..pc {
            let ty = *section.get(i).ok_or("truncated WASM param type")?;
            i += 1;
            if ty != I32 && ty != I64 {
                return Err("WASM virtualizer supports i32/i64 parameters only".into());
            }
            params.push(ty);
        }
        let (rc, n) = read_u32(section, i)?;
        i = n;
        let mut results = Vec::new();
        for _ in 0..rc {
            let ty = *section.get(i).ok_or("truncated WASM result type")?;
            i += 1;
            if ty != I32 && ty != I64 {
                return Err("WASM virtualizer supports i32/i64 results only".into());
            }
            results.push(ty);
        }
        if pc > 16 {
            return Err("too many WASM parameters".into());
        }
        out.push(FuncType { params, results });
    }
    Ok(out)
}

fn parse_funcs(section: &[u8]) -> Result<Vec<u32>, String> {
    let (count, mut i) = read_u32(section, 0)?;
    let mut out = Vec::new();
    for _ in 0..count {
        let (ty, n) = read_u32(section, i)?;
        i = n;
        out.push(ty);
    }
    Ok(out)
}

fn parse_memory(section: &[u8]) -> Result<u32, String> {
    let (count, mut i) = read_u32(section, 0)?;
    if count != 1 {
        return Err("WASM virtualizer supports one memory".into());
    }
    let flags = *section.get(i).ok_or("truncated WASM memory flags")?;
    i += 1;
    let (min, n) = read_u32(section, i)?;
    i = n;
    if flags & 1 != 0 {
        let (_max, n) = read_u32(section, i)?;
        let _ = n;
    }
    if min == 0 {
        return Ok(1);
    }
    Ok(min)
}

fn parse_exports(section: &[u8]) -> Result<Vec<(String, u32)>, String> {
    let (count, mut i) = read_u32(section, 0)?;
    let mut out = Vec::new();
    for _ in 0..count {
        let (len, n) = read_u32(section, i)?;
        i = n;
        let end = i + len as usize;
        if end > section.len() {
            return Err("truncated WASM export name".into());
        }
        let name = std::str::from_utf8(&section[i..end])
            .map_err(|_| "WASM export name is not UTF-8")?
            .to_string();
        i = end;
        let kind = *section.get(i).ok_or("truncated WASM export")?;
        i += 1;
        let (idx, n) = read_u32(section, i)?;
        i = n;
        if kind == 0 {
            out.push((name, idx));
        }
    }
    Ok(out)
}

fn parse_code(section: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let (count, mut i) = read_u32(section, 0)?;
    let mut out = Vec::new();
    for _ in 0..count {
        let (size, n) = read_u32(section, i)?;
        i = n;
        let end = i + size as usize;
        if end > section.len() {
            return Err("truncated WASM body".into());
        }
        out.push(section[i..end].to_vec());
        i = end;
    }
    Ok(out)
}

fn parse_data(section: &[u8]) -> Result<Vec<(u32, Vec<u8>)>, String> {
    let (count, mut i) = read_u32(section, 0)?;
    let mut out = Vec::new();
    for _ in 0..count {
        let (flags, n) = read_u32(section, i)?;
        i = n;
        if flags != 0 {
            return Err("WASM virtualizer supports active data segments only".into());
        }
        if section.get(i) != Some(&0x41) {
            return Err("WASM data offset must be i32.const".into());
        }
        i += 1;
        let (offset, n) = read_i32(section, i)?;
        i = n;
        if offset < 0 {
            return Err("WASM data offset is negative".into());
        }
        if section.get(i) != Some(&0x0b) {
            return Err("WASM data offset must end with end".into());
        }
        i += 1;
        let (len, n) = read_u32(section, i)?;
        i = n;
        let end = i + len as usize;
        if end > section.len() {
            return Err("truncated WASM data segment".into());
        }
        out.push((offset as u32, section[i..end].to_vec()));
        i = end;
    }
    Ok(out)
}

fn lift_function(name: &str, sig: &FuncType, body: &[u8]) -> Result<Function, String> {
    let (local_decls, mut i) = read_u32(body, 0)?;
    let mut extra_locals = 0u32;
    for _ in 0..local_decls {
        let (count, n) = read_u32(body, i)?;
        i = n;
        let ty = *body.get(i).ok_or("truncated WASM locals")?;
        i += 1;
        if ty != I32 && ty != I64 {
            return Err("WASM virtualizer supports i32/i64 locals only".into());
        }
        extra_locals += count;
    }
    let params = sig.params.len() as u8;
    let locals = u32::from(params) + extra_locals;
    if locals > 255 {
        return Err("too many WASM locals".into());
    }
    let mut code = vec![Inst::Enter(locals as u8), Inst::HostCheck];
    for p in 0..params {
        code.push(Inst::LoadArg(p));
        code.push(Inst::StoreLocal(p));
    }
    let mut if_stack: Vec<(usize, Option<usize>)> = Vec::new();
    while i < body.len() {
        let op = body[i];
        i += 1;
        match op {
            0x00 => return Err("WASM unreachable is not supported".into()),
            0x01 => code.push(Inst::Nop),
            0x0b => {
                if let Some((jz_at, jmp_at)) = if_stack.pop() {
                    if let Some(jmp_at) = jmp_at {
                        let end = code.len();
                        code[jmp_at] = Inst::Jmp(end);
                        let _ = jz_at;
                    } else {
                        let end = code.len();
                        code[jz_at] = Inst::Jz(end);
                    }
                } else {
                    break;
                }
            }
            0x0f => code.push(Inst::Ret),
            0x10 => {
                let (idx, n) = read_u32(body, i)?;
                i = n;
                code.push(Inst::Call(idx as u16));
            }
            0x1a => code.push(Inst::Pop),
            0x20 => {
                let (idx, n) = read_u32(body, i)?;
                i = n;
                code.push(Inst::LoadLocal(idx as u8));
            }
            0x21 => {
                let (idx, n) = read_u32(body, i)?;
                i = n;
                code.push(Inst::StoreLocal(idx as u8));
            }
            0x22 => {
                let (idx, n) = read_u32(body, i)?;
                i = n;
                code.push(Inst::Dup);
                code.push(Inst::StoreLocal(idx as u8));
            }
            0x28 | 0x29 | 0x2c | 0x2d | 0x36 | 0x37 | 0x3a => {
                let (_align, n) = read_u32(body, i)?;
                i = n;
                let (offset, n) = read_u32(body, i)?;
                i = n;
                if offset != 0 {
                    code.push(Inst::PushI64(i64::from(offset)));
                    code.push(Inst::Add);
                }
                match op {
                    0x28 => code.push(Inst::Load32),
                    0x29 => code.push(Inst::Load64),
                    0x2c => {
                        code.push(Inst::Load8);
                        code.push(Inst::PushI64(24));
                        code.push(Inst::Shl);
                        code.push(Inst::PushI64(24));
                        code.push(Inst::ShrS);
                        code.push(Inst::TruncI32);
                    }
                    0x2d => code.push(Inst::Load8),
                    0x36 => code.push(Inst::Store32),
                    0x37 => code.push(Inst::Store64),
                    0x3a => code.push(Inst::Store8),
                    _ => {}
                }
            }
            0x3f => {
                let _reserved = *body.get(i).ok_or("truncated memory.size")?;
                i += 1;
                code.push(Inst::MemSize);
                code.push(Inst::PushI64(WASM_PAGE_BYTES as i64));
                code.push(Inst::Div);
            }
            0x40 => {
                let _reserved = *body.get(i).ok_or("truncated memory.grow")?;
                i += 1;
                code.push(Inst::MemGrow);
            }
            0x41 => {
                let (val, n) = read_i32(body, i)?;
                i = n;
                code.push(Inst::PushI64(i64::from(val)));
            }
            0x42 => {
                let (val, n) = read_i64(body, i)?;
                i = n;
                code.push(Inst::PushI64(val));
            }
            0x45 => {
                code.push(Inst::PushI64(0));
                code.push(Inst::Eq);
            }
            0x46 => code.push(Inst::Eq),
            0x47 => code.push(Inst::Ne),
            0x48 | 0x49 => code.push(Inst::Lt),
            0x4a | 0x4b => code.push(Inst::Gt),
            0x4c | 0x4d => code.push(Inst::Le),
            0x4e | 0x4f => code.push(Inst::Ge),
            0x50 => {
                code.push(Inst::PushI64(0));
                code.push(Inst::Eq);
            }
            0x51 => code.push(Inst::Eq),
            0x52 => code.push(Inst::Ne),
            0x53 | 0x54 => code.push(Inst::Lt),
            0x55 | 0x56 => code.push(Inst::Gt),
            0x57 | 0x58 => code.push(Inst::Le),
            0x59 | 0x5a => code.push(Inst::Ge),
            0x6a => {
                code.push(Inst::Add);
                code.push(Inst::TruncI32);
            }
            0x6b => {
                code.push(Inst::Sub);
                code.push(Inst::TruncI32);
            }
            0x6c => {
                code.push(Inst::Mul);
                code.push(Inst::TruncI32);
            }
            0x6d | 0x6e => {
                code.push(Inst::Div);
                code.push(Inst::TruncI32);
            }
            0x6f | 0x70 => {
                code.push(Inst::Mod);
                code.push(Inst::TruncI32);
            }
            0x71 => {
                code.push(Inst::And);
                code.push(Inst::TruncI32);
            }
            0x72 => {
                code.push(Inst::Or);
                code.push(Inst::TruncI32);
            }
            0x73 => {
                code.push(Inst::Xor);
                code.push(Inst::TruncI32);
            }
            0x74 => {
                code.push(Inst::Shl);
                code.push(Inst::TruncI32);
            }
            0x75 => {
                code.push(Inst::ShrS);
                code.push(Inst::TruncI32);
            }
            0x76 => {
                code.push(Inst::ShrU);
                code.push(Inst::TruncI32);
            }
            0x7c => code.push(Inst::Add),
            0x7d => code.push(Inst::Sub),
            0x7e => code.push(Inst::Mul),
            0x7f | 0x80 => code.push(Inst::Div),
            0x81 | 0x82 => code.push(Inst::Mod),
            0x83 => code.push(Inst::And),
            0x84 => code.push(Inst::Or),
            0x85 => code.push(Inst::Xor),
            0x86 => code.push(Inst::Shl),
            0x87 => code.push(Inst::ShrS),
            0x88 => code.push(Inst::ShrU),
            0x04 => {
                let _blockty = *body.get(i).ok_or("truncated WASM if")?;
                i += 1;
                let jz_at = code.len();
                code.push(Inst::Jz(0));
                if_stack.push((jz_at, None));
            }
            0x05 => {
                let Some((jz_at, _)) = if_stack.pop() else {
                    return Err("WASM else without if".into());
                };
                let jmp_at = code.len();
                code.push(Inst::Jmp(0));
                let else_pc = code.len();
                code[jz_at] = Inst::Jz(else_pc);
                if_stack.push((jz_at, Some(jmp_at)));
            }
            other => return Err(format!("unsupported WASM opcode 0x{other:02x}")),
        }
    }
    if sig.results[0] == I32 {
        code.push(Inst::TruncI32);
    }
    code.push(Inst::Ret);
    Ok(Function {
        name: name.to_string(),
        arity: params,
        locals: locals as u8,
        code,
    })
}

fn read_u32(bytes: &[u8], mut i: usize) -> Result<(u32, usize), String> {
    let mut result = 0u32;
    let mut shift = 0;
    loop {
        let b = *bytes.get(i).ok_or("truncated WASM leb128")?;
        i += 1;
        result |= u32::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((result, i));
        }
        shift += 7;
        if shift > 28 {
            return Err("WASM leb128 too long".into());
        }
    }
}

fn read_i32(bytes: &[u8], mut i: usize) -> Result<(i32, usize), String> {
    let mut result = 0i32;
    let mut shift = 0;
    loop {
        let b = *bytes.get(i).ok_or("truncated WASM signed leb128")?;
        i += 1;
        result |= i32::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 32 && (b & 0x40) != 0 {
                result |= !0 << shift;
            }
            return Ok((result, i));
        }
        if shift >= 35 {
            return Err("WASM signed leb128 too long".into());
        }
    }
}

fn read_i64(bytes: &[u8], mut i: usize) -> Result<(i64, usize), String> {
    let mut result = 0i64;
    let mut shift = 0;
    loop {
        let b = *bytes.get(i).ok_or("truncated WASM signed leb128")?;
        i += 1;
        result |= i64::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Ok((result, i));
        }
        if shift >= 70 {
            return Err("WASM signed leb128 too long".into());
        }
    }
}

/// Encode a tiny exported i32 binary function for tests and the sample game.
pub fn encode_i32_binop_module(export: &str, opcode: u8) -> Vec<u8> {
    let body = vec![0x00, 0x20, 0x00, 0x20, 0x01, opcode, 0x0b];

    let mut module = Vec::from(WASM_MAGIC);
    module.extend_from_slice(&[1, 0, 0, 0]);
    module.push(1);
    module.push(7);
    module.extend_from_slice(&[1, 0x60, 2, I32, I32, 1, I32]);
    module.push(3);
    module.push(2);
    module.extend_from_slice(&[1, 0]);
    let name = export.as_bytes();
    module.push(7);
    module.push((1 + 1 + name.len() + 1 + 1) as u8);
    module.push(1);
    module.push(name.len() as u8);
    module.extend_from_slice(name);
    module.push(0);
    module.push(0);
    module.push(10);
    module.push((1 + 1 + body.len()) as u8);
    module.push(1);
    module.push(body.len() as u8);
    module.extend_from_slice(&body);
    module
}

pub fn encode_license_wasm() -> Vec<u8> {
    let mut body = vec![0x00, 0x20, 0x00, 0x41];
    write_i32(&mut body, 424242);
    body.push(0x46);
    body.push(0x0b);

    let mut module = Vec::from(WASM_MAGIC);
    module.extend_from_slice(&[1, 0, 0, 0]);
    module.push(1);
    module.push(6);
    module.extend_from_slice(&[1, 0x60, 1, I32, 1, I32]);
    module.push(3);
    module.push(2);
    module.extend_from_slice(&[1, 0]);
    let name = b"check_license";
    module.push(7);
    module.push((1 + 1 + name.len() + 1 + 1) as u8);
    module.push(1);
    module.push(name.len() as u8);
    module.extend_from_slice(name);
    module.push(0);
    module.push(0);
    module.push(10);
    module.push((1 + 1 + body.len()) as u8);
    module.push(1);
    module.push(body.len() as u8);
    module.extend_from_slice(&body);
    module
}

/// Two-function i64 module: `add1(x)=x+1`, `run(x)` stores `add1(x)` as i64 at
/// address 0 and returns the loaded i64 plus `0x100000000`.
pub fn encode_i64_memory_call_module() -> Vec<u8> {
    // func 0: add1(i64) -> i64 : local.get 0; i64.const 1; i64.add; end
    let add1 = vec![0x00, 0x20, 0x00, 0x42, 0x01, 0x7c, 0x0b];
    // func 1: run(i64) -> i64
    // i32.const 0; local.get 0; call 0; i64.store; i32.const 0; i64.load;
    // i64.const 0x100000000; i64.add; end
    let mut run = vec![0x00, 0x41, 0x00, 0x20, 0x00, 0x10, 0x00];
    run.extend_from_slice(&[0x37, 0x03, 0x00]); // i64.store align=3 offset=0
    run.extend_from_slice(&[0x41, 0x00, 0x29, 0x03, 0x00]); // i64.load
    run.push(0x42);
    write_i64(&mut run, 0x1_0000_0000);
    run.push(0x7c);
    run.push(0x0b);

    let mut module = Vec::from(WASM_MAGIC);
    module.extend_from_slice(&[1, 0, 0, 0]);
    // types: (i64)->i64 twice
    module.push(1);
    module.push(11);
    module.extend_from_slice(&[2, 0x60, 1, I64, 1, I64, 0x60, 1, I64, 1, I64]);
    // funcs
    module.push(3);
    module.push(3);
    module.extend_from_slice(&[2, 0, 1]);
    // memory min 1
    module.push(5);
    module.push(3);
    module.extend_from_slice(&[1, 0, 1]);
    // exports: add1=0, run=1
    let mut exports = Vec::new();
    exports.push(2);
    for (name, idx) in [("add1", 0u8), ("run", 1u8)] {
        exports.push(name.len() as u8);
        exports.extend_from_slice(name.as_bytes());
        exports.push(0);
        exports.push(idx);
    }
    module.push(7);
    module.push(exports.len() as u8);
    module.extend_from_slice(&exports);
    // code
    let mut code = Vec::new();
    code.push(2);
    code.push(add1.len() as u8);
    code.extend_from_slice(&add1);
    code.push(run.len() as u8);
    code.extend_from_slice(&run);
    module.push(10);
    module.push(code.len() as u8);
    module.extend_from_slice(&code);
    module
}

fn write_i64(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let mut b = (value as u8) & 0x7f;
        value >>= 7;
        let done = (value == 0 && b & 0x40 == 0) || (value == -1 && b & 0x40 != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

fn write_i32(out: &mut Vec<u8>, mut value: i32) {
    loop {
        let mut b = (value as u8) & 0x7f;
        value >>= 7;
        let done = (value == 0 && b & 0x40 == 0) || (value == -1 && b & 0x40 != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{eval_program, Value};

    #[test]
    fn lifts_add_module() {
        let wasm = encode_i32_binop_module("add", 0x6a);
        let program = compile_wasm(&wasm).expect("lift");
        let v = eval_program(&program, "add", &[Value::I64(2), Value::I64(40)]).unwrap();
        assert_eq!(v, Value::I64(42));
    }

    #[test]
    fn lifts_license_module() {
        let wasm = encode_license_wasm();
        let program = compile_wasm(&wasm).expect("lift");
        let ok = eval_program(&program, "check_license", &[Value::I64(424242)]).unwrap();
        let bad = eval_program(&program, "check_license", &[Value::I64(7)]).unwrap();
        assert_eq!(ok, Value::I64(1));
        assert_eq!(bad, Value::I64(0));
    }
}
