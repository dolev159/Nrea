//! WASM subset lifter: virtualizes small i32 modules into NREA bytecode.
//!
//! Supported: type/function/export/code sections, i32.const, local.get/set/tee,
//! i32.add/sub/mul/div_s/rem_s, i32.eq/ne/lt_s/gt_s/le_s/ge_s, if/else/end,
//! return, call, drop, nop.

use crate::ir::{Function, Inst, Program};

const WASM_MAGIC: &[u8] = b"\0asm";

pub fn compile_wasm(bytes: &[u8]) -> Result<Program, String> {
    if bytes.len() < 8 || &bytes[..4] != WASM_MAGIC {
        return Err("not a WASM module".into());
    }
    if bytes[4..8] != [1, 0, 0, 0] {
        return Err("unsupported WASM version".into());
    }
    let mut i = 8usize;
    let mut types: Vec<(u8, u8)> = Vec::new(); // (params, results)
    let mut func_types: Vec<u32> = Vec::new();
    let mut exports: Vec<(String, u32)> = Vec::new();
    let mut bodies: Vec<Vec<u8>> = Vec::new();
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
            7 => exports = parse_exports(section)?,
            10 => bodies = parse_code(section)?,
            0 | 2 | 4 | 5 | 6 | 8 | 9 | 11 | 12 => {}
            other => return Err(format!("unsupported WASM section {other}")),
        }
        i = end;
    }
    if func_types.len() != bodies.len() {
        return Err("WASM function/code count mismatch".into());
    }
    let mut functions = Vec::new();
    for (fi, body) in bodies.iter().enumerate() {
        let ty = *func_types.get(fi).ok_or("missing function type")? as usize;
        let (params, results) = *types.get(ty).ok_or("WASM type index out of range")?;
        if results != 1 {
            return Err("WASM virtualizer requires functions that return one i32".into());
        }
        let name = exports
            .iter()
            .find(|(_, idx)| *idx as usize == fi)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| format!("wasm_{fi}"));
        functions.push(lift_function(&name, params, body)?);
    }
    if functions.is_empty() {
        return Err("WASM module has no functions".into());
    }
    Ok(Program {
        functions,
        strings: Vec::new(),
        dispatch_tables: Vec::new(),
    })
}

fn parse_types(section: &[u8]) -> Result<Vec<(u8, u8)>, String> {
    let (count, mut i) = read_u32(section, 0)?;
    let mut out = Vec::new();
    for _ in 0..count {
        if section.get(i) != Some(&0x60) {
            return Err("WASM type is not a function".into());
        }
        i += 1;
        let (pc, n) = read_u32(section, i)?;
        i = n;
        for _ in 0..pc {
            if section.get(i) != Some(&0x7f) {
                return Err("WASM virtualizer supports i32 parameters only".into());
            }
            i += 1;
        }
        let (rc, n) = read_u32(section, i)?;
        i = n;
        for _ in 0..rc {
            if section.get(i) != Some(&0x7f) {
                return Err("WASM virtualizer supports i32 results only".into());
            }
            i += 1;
        }
        if pc > 16 {
            return Err("too many WASM parameters".into());
        }
        out.push((pc as u8, rc as u8));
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

fn lift_function(name: &str, params: u8, body: &[u8]) -> Result<Function, String> {
    let (local_decls, mut i) = read_u32(body, 0)?;
    let mut extra_locals = 0u32;
    for _ in 0..local_decls {
        let (count, n) = read_u32(body, i)?;
        i = n;
        let ty = *body.get(i).ok_or("truncated WASM locals")?;
        i += 1;
        if ty != 0x7f {
            return Err("WASM virtualizer supports i32 locals only".into());
        }
        extra_locals += count;
    }
    let locals = u32::from(params) + extra_locals;
    if locals > 255 {
        return Err("too many WASM locals".into());
    }
    let mut code = vec![Inst::Enter(locals as u8), Inst::HostCheck];
    for i in 0..params {
        code.push(Inst::LoadArg(i));
        code.push(Inst::StoreLocal(i));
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
                    // function end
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
            0x41 => {
                let (val, n) = read_i32(body, i)?;
                i = n;
                code.push(Inst::PushI64(i64::from(val)));
            }
            0x45..=0x4f => {
                // i32 comparisons: eqz, eq, ne, lt_s, lt_u, gt_s, gt_u, le_s, le_u, ge_s, ge_u
                match op {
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
                    _ => {}
                }
            }
            0x6a => code.push(Inst::Add),
            0x6b => code.push(Inst::Sub),
            0x6c => code.push(Inst::Mul),
            0x6d | 0x6e => code.push(Inst::Div),
            0x6f | 0x70 => code.push(Inst::Mod),
            0x04 => {
                // if
                let _blockty = *body.get(i).ok_or("truncated WASM if")?;
                i += 1;
                let jz_at = code.len();
                code.push(Inst::Jz(0));
                if_stack.push((jz_at, None));
            }
            0x05 => {
                // else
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

/// Encode a tiny exported i32 binary function for tests and the sample game.
pub fn encode_i32_binop_module(export: &str, opcode: u8) -> Vec<u8> {
    let body = vec![0x00, 0x20, 0x00, 0x20, 0x01, opcode, 0x0b];

    let mut module = Vec::from(WASM_MAGIC);
    module.extend_from_slice(&[1, 0, 0, 0]);
    // type section: (i32, i32) -> i32
    module.push(1);
    module.push(7);
    module.extend_from_slice(&[1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
    // function section
    module.push(3);
    module.push(2);
    module.extend_from_slice(&[1, 0]);
    // export
    let name = export.as_bytes();
    module.push(7);
    module.push((1 + 1 + name.len() + 1 + 1) as u8);
    module.push(1);
    module.push(name.len() as u8);
    module.extend_from_slice(name);
    module.push(0);
    module.push(0);
    // code
    module.push(10);
    module.push((1 + 1 + body.len()) as u8);
    module.push(1);
    module.push(body.len() as u8);
    module.extend_from_slice(&body);
    module
}

pub fn encode_license_wasm() -> Vec<u8> {
    // check_license(code) -> 1 if code == 424242 else 0
    let mut body = vec![0x00, 0x20, 0x00, 0x41];
    // 424242 leb
    write_i32(&mut body, 424242);
    body.push(0x46); // i32.eq
    body.push(0x0b);

    let mut module = Vec::from(WASM_MAGIC);
    module.extend_from_slice(&[1, 0, 0, 0]);
    module.push(1);
    module.push(6);
    module.extend_from_slice(&[1, 0x60, 1, 0x7f, 1, 0x7f]);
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
