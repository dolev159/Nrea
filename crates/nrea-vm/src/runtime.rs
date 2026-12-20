//! Decoded-bytecode interpreter for flattened, integrity-checked modules.

use crate::compile::{decode_function, DecodedInst, EncodedProgram};
use crate::guards::enforce_runtime;
use crate::ir::{
    initial_memory, mem_copy, mem_fill, mem_grow, mem_load, mem_store, pop_addr, pop_usize, Value,
};
use crate::opcode::{check_jump, MAX_CALL_DEPTH, MAX_STEPS};

#[derive(Default)]
pub struct RunOptions {
    pub strict_debugger: bool,
}

struct Frame {
    func: u16,
    pc: usize,
    locals: Vec<Value>,
    args: Vec<Value>,
    stack: Vec<Value>,
    decoded: Vec<DecodedInst>,
}

pub fn run_encoded(
    program: &EncodedProgram,
    func: &str,
    args: &[Value],
    options: &RunOptions,
) -> Result<Value, String> {
    enforce_runtime(options.strict_debugger)?;
    let idx = program
        .functions
        .iter()
        .position(|f| f.name == func)
        .ok_or_else(|| format!("unknown function '{func}'"))?;
    let decoded_fns = decode_all(program)?;
    let mut frames = vec![make_frame(program, &decoded_fns, idx as u16, args)?];
    let mut memory = if program.memory.is_empty() {
        initial_memory(&crate::ir::Program {
            functions: Vec::new(),
            strings: Vec::new(),
            dispatch_tables: Vec::new(),
            memory: Vec::new(),
        })?
    } else {
        if program.memory.len() > crate::opcode::MAX_SCRATCH_BYTES {
            return Err("scratch memory exceeds the VM limit".into());
        }
        program.memory.clone()
    };
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps > MAX_STEPS {
            return Err("interpreter step limit exceeded".into());
        }
        let fi = frames.len() - 1;
        if frames[fi].pc >= frames[fi].decoded.len() {
            let name = program.functions[frames[fi].func as usize].name.clone();
            let ret = frames[fi]
                .stack
                .pop()
                .ok_or_else(|| format!("function '{name}' produced no return value"))?;
            frames.pop();
            if frames.is_empty() {
                return Ok(ret);
            }
            frames.last_mut().unwrap().stack.push(ret);
            continue;
        }
        let pc = frames[fi].pc;
        let inst = frames[fi].decoded[pc];
        match inst {
            DecodedInst::Nop => frames[fi].pc += 1,
            DecodedInst::HostCheck => {
                enforce_runtime(options.strict_debugger)?;
                frames[fi].pc += 1;
            }
            DecodedInst::Halt => {
                return Err("protected module halted".into());
            }
            DecodedInst::PushI64(v) => {
                frames[fi].stack.push(Value::I64(v));
                frames[fi].pc += 1;
            }
            DecodedInst::PushStr(i) => {
                let s = program
                    .strings
                    .get(i as usize)
                    .ok_or_else(|| format!("string index {i} out of range"))?;
                frames[fi].stack.push(Value::Str(s.clone()));
                frames[fi].pc += 1;
            }
            DecodedInst::Pop => {
                frames[fi].stack.pop().ok_or("stack underflow on pop")?;
                frames[fi].pc += 1;
            }
            DecodedInst::Dup => {
                let v = frames[fi]
                    .stack
                    .last()
                    .cloned()
                    .ok_or("stack underflow on dup")?;
                frames[fi].stack.push(v);
                frames[fi].pc += 1;
            }
            DecodedInst::Swap => {
                let b = frames[fi].stack.pop().ok_or("stack underflow on swap")?;
                let a = frames[fi].stack.pop().ok_or("stack underflow on swap")?;
                frames[fi].stack.push(b);
                frames[fi].stack.push(a);
                frames[fi].pc += 1;
            }
            DecodedInst::LoadArg(i) => {
                let v = frames[fi]
                    .args
                    .get(i as usize)
                    .cloned()
                    .ok_or_else(|| format!("argument {i} missing"))?;
                frames[fi].stack.push(v);
                frames[fi].pc += 1;
            }
            DecodedInst::LoadLocal(i) => {
                let v = frames[fi]
                    .locals
                    .get(i as usize)
                    .cloned()
                    .ok_or_else(|| format!("local {i} missing"))?;
                frames[fi].stack.push(v);
                frames[fi].pc += 1;
            }
            DecodedInst::StoreLocal(i) => {
                let v = frames[fi].stack.pop().ok_or("stack underflow on store")?;
                let slot = frames[fi]
                    .locals
                    .get_mut(i as usize)
                    .ok_or_else(|| format!("local {i} missing"))?;
                *slot = v;
                frames[fi].pc += 1;
            }
            DecodedInst::Add
            | DecodedInst::Sub
            | DecodedInst::Mul
            | DecodedInst::Div
            | DecodedInst::Mod
            | DecodedInst::And
            | DecodedInst::Or
            | DecodedInst::Xor
            | DecodedInst::Shl
            | DecodedInst::ShrS
            | DecodedInst::ShrU => {
                let b = frames[fi].stack.pop().ok_or("stack underflow")?.as_i64()?;
                let a = frames[fi].stack.pop().ok_or("stack underflow")?.as_i64()?;
                let r = bin_decoded(&inst, a, b)?;
                frames[fi].stack.push(Value::I64(r));
                frames[fi].pc += 1;
            }
            DecodedInst::Not => {
                let a = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on not")?
                    .as_i64()?;
                frames[fi].stack.push(Value::I64(!a));
                frames[fi].pc += 1;
            }
            DecodedInst::TruncI32 => {
                let a = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on trunc")?
                    .as_i64()?;
                frames[fi].stack.push(Value::I64(i64::from(a as i32)));
                frames[fi].pc += 1;
            }
            DecodedInst::Eq
            | DecodedInst::Ne
            | DecodedInst::Lt
            | DecodedInst::Gt
            | DecodedInst::Le
            | DecodedInst::Ge => {
                let b = frames[fi].stack.pop().ok_or("stack underflow")?;
                let a = frames[fi].stack.pop().ok_or("stack underflow")?;
                let r = compare(&inst, &a, &b)?;
                frames[fi].stack.push(Value::I64(i64::from(r)));
                frames[fi].pc += 1;
            }
            DecodedInst::Jmp(t) => {
                let len = frames[fi].decoded.len();
                frames[fi].pc = check_jump(t, len)?;
            }
            DecodedInst::Jz(t) => {
                let v = frames[fi].stack.pop().ok_or("stack underflow on jz")?;
                if !v.truthy()? {
                    let len = frames[fi].decoded.len();
                    frames[fi].pc = check_jump(t, len)?;
                } else {
                    frames[fi].pc += 1;
                }
            }
            DecodedInst::Jnz(t) => {
                let v = frames[fi].stack.pop().ok_or("stack underflow on jnz")?;
                if v.truthy()? {
                    let len = frames[fi].decoded.len();
                    frames[fi].pc = check_jump(t, len)?;
                } else {
                    frames[fi].pc += 1;
                }
            }
            DecodedInst::Call(target) => {
                if frames.len() >= MAX_CALL_DEPTH {
                    return Err("call depth limit exceeded".into());
                }
                let callee = program
                    .functions
                    .get(target as usize)
                    .ok_or_else(|| format!("call target {target} missing"))?;
                let mut call_args = Vec::new();
                for _ in 0..callee.arity {
                    call_args.push(frames[fi].stack.pop().ok_or("stack underflow on call")?);
                }
                call_args.reverse();
                frames[fi].pc += 1;
                frames.push(make_frame(program, &decoded_fns, target, &call_args)?);
            }
            DecodedInst::Ret => {
                let name = program.functions[frames[fi].func as usize].name.clone();
                let ret = frames[fi]
                    .stack
                    .pop()
                    .ok_or_else(|| format!("function '{name}' produced no return value"))?;
                frames.pop();
                if frames.is_empty() {
                    return Ok(ret);
                }
                frames.last_mut().unwrap().stack.push(ret);
            }
            DecodedInst::Enter(n) => {
                if frames[fi].locals.len() < n as usize {
                    frames[fi].locals.resize(n as usize, Value::I64(0));
                }
                frames[fi].pc += 1;
            }
            DecodedInst::OpaqueEven => {
                let x = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on opaque")?
                    .as_i64()?;
                let even = x.wrapping_mul(x.wrapping_add(1)) % 2 == 0;
                frames[fi].stack.push(Value::I64(i64::from(even)));
                frames[fi].pc += 1;
            }
            DecodedInst::SetState(v) => {
                frames[fi].stack.push(Value::I64(v as i64));
                frames[fi].pc += 1;
            }
            DecodedInst::Dispatch(table) => {
                let state = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on dispatch")?
                    .as_i64()? as u64;
                let entries = program
                    .dispatch_tables
                    .get(table as usize)
                    .ok_or_else(|| format!("dispatch table {table} missing"))?;
                let target = entries
                    .iter()
                    .find(|(id, _)| *id == state)
                    .map(|(_, pc)| *pc as usize)
                    .ok_or_else(|| format!("unknown dispatcher state {state}"))?;
                let len = frames[fi].decoded.len();
                frames[fi].pc = check_jump(target, len)?;
            }
            DecodedInst::Load8 => {
                let addr = pop_addr(&mut frames[fi].stack)?;
                let b = mem_load(&memory, addr, 1)?[0];
                frames[fi].stack.push(Value::I64(i64::from(b)));
                frames[fi].pc += 1;
            }
            DecodedInst::Store8 => {
                let val = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on store8")?
                    .as_i64()?;
                let addr = pop_addr(&mut frames[fi].stack)?;
                mem_store(&mut memory, addr, &[val as u8])?;
                frames[fi].pc += 1;
            }
            DecodedInst::Load32 => {
                let addr = pop_addr(&mut frames[fi].stack)?;
                let bytes = mem_load(&memory, addr, 4)?;
                let v = u32::from_le_bytes(bytes.try_into().unwrap());
                frames[fi].stack.push(Value::I64(i64::from(v as i32)));
                frames[fi].pc += 1;
            }
            DecodedInst::Store32 => {
                let val = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on store32")?
                    .as_i64()?;
                let addr = pop_addr(&mut frames[fi].stack)?;
                mem_store(&mut memory, addr, &(val as u32).to_le_bytes())?;
                frames[fi].pc += 1;
            }
            DecodedInst::Load64 => {
                let addr = pop_addr(&mut frames[fi].stack)?;
                let bytes = mem_load(&memory, addr, 8)?;
                frames[fi]
                    .stack
                    .push(Value::I64(i64::from_le_bytes(bytes.try_into().unwrap())));
                frames[fi].pc += 1;
            }
            DecodedInst::Store64 => {
                let val = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on store64")?
                    .as_i64()?;
                let addr = pop_addr(&mut frames[fi].stack)?;
                mem_store(&mut memory, addr, &val.to_le_bytes())?;
                frames[fi].pc += 1;
            }
            DecodedInst::MemSize => {
                frames[fi].stack.push(Value::I64(memory.len() as i64));
                frames[fi].pc += 1;
            }
            DecodedInst::MemGrow => {
                let pages = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on mem_grow")?
                    .as_i64()?;
                let old = mem_grow(&mut memory, pages)?;
                frames[fi].stack.push(Value::I64(old));
                frames[fi].pc += 1;
            }
            DecodedInst::MemCopy => {
                let n = pop_usize(&mut frames[fi].stack, "mem_copy length")?;
                let src = pop_addr(&mut frames[fi].stack)?;
                let dst = pop_addr(&mut frames[fi].stack)?;
                mem_copy(&mut memory, dst, src, n)?;
                frames[fi].pc += 1;
            }
            DecodedInst::MemFill => {
                let n = pop_usize(&mut frames[fi].stack, "mem_fill length")?;
                let val = frames[fi]
                    .stack
                    .pop()
                    .ok_or("stack underflow on mem_fill")?
                    .as_i64()?;
                let dst = pop_addr(&mut frames[fi].stack)?;
                mem_fill(&mut memory, dst, val as u8, n)?;
                frames[fi].pc += 1;
            }
        }
    }
}

fn decode_all(program: &EncodedProgram) -> Result<Vec<Vec<DecodedInst>>, String> {
    let mut decoded = Vec::with_capacity(program.functions.len());
    for func in &program.functions {
        let insts = decode_function(func, &program.map, &program.seed)?;
        let len = insts.len();
        for inst in &insts {
            match inst {
                DecodedInst::Jmp(t) | DecodedInst::Jz(t) | DecodedInst::Jnz(t) => {
                    check_jump(*t, len)?;
                }
                _ => {}
            }
        }
        decoded.push(insts);
    }
    Ok(decoded)
}

fn make_frame(
    program: &EncodedProgram,
    decoded_fns: &[Vec<DecodedInst>],
    idx: u16,
    args: &[Value],
) -> Result<Frame, String> {
    let func = program
        .functions
        .get(idx as usize)
        .ok_or_else(|| format!("function index {idx} out of range"))?;
    if args.len() != func.arity as usize {
        return Err(format!(
            "function '{}' expects {} argument(s), got {}",
            func.name,
            func.arity,
            args.len()
        ));
    }
    let decoded = decoded_fns
        .get(idx as usize)
        .cloned()
        .ok_or_else(|| format!("function index {idx} out of range"))?;
    let mut locals = vec![Value::I64(0); func.locals.max(func.arity) as usize];
    for (i, arg) in args.iter().enumerate() {
        if i < locals.len() {
            locals[i] = arg.clone();
        }
    }
    Ok(Frame {
        func: idx,
        pc: 0,
        locals,
        args: args.to_vec(),
        stack: Vec::new(),
        decoded,
    })
}

fn bin_decoded(op: &DecodedInst, a: i64, b: i64) -> Result<i64, String> {
    Ok(match op {
        DecodedInst::Add => a.wrapping_add(b),
        DecodedInst::Sub => a.wrapping_sub(b),
        DecodedInst::Mul => a.wrapping_mul(b),
        DecodedInst::Div => {
            if b == 0 {
                return Err("division by zero".into());
            }
            a.wrapping_div(b)
        }
        DecodedInst::Mod => {
            if b == 0 {
                return Err("modulo by zero".into());
            }
            a.wrapping_rem(b)
        }
        DecodedInst::And => a & b,
        DecodedInst::Or => a | b,
        DecodedInst::Xor => a ^ b,
        DecodedInst::Shl => a.wrapping_shl((b as u32) & 63),
        DecodedInst::ShrS => a.wrapping_shr((b as u32) & 63),
        DecodedInst::ShrU => ((a as u64).wrapping_shr((b as u32) & 63)) as i64,
        _ => return Err("invalid binary op".into()),
    })
}

fn compare(op: &DecodedInst, a: &Value, b: &Value) -> Result<bool, String> {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => Ok(match op {
            DecodedInst::Eq => x == y,
            DecodedInst::Ne => x != y,
            DecodedInst::Lt => x < y,
            DecodedInst::Gt => x > y,
            DecodedInst::Le => x <= y,
            DecodedInst::Ge => x >= y,
            _ => return Err("invalid comparison".into()),
        }),
        _ => {
            let x = a.as_i64()?;
            let y = b.as_i64()?;
            Ok(match op {
                DecodedInst::Eq => x == y,
                DecodedInst::Ne => x != y,
                DecodedInst::Lt => x < y,
                DecodedInst::Gt => x > y,
                DecodedInst::Le => x <= y,
                DecodedInst::Ge => x >= y,
                _ => return Err("invalid comparison".into()),
            })
        }
    }
}
