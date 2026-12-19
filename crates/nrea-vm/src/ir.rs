//! Canonical IR, unprotected interpreter, and bytecode assembly.

use crate::opcode::Op;
use crate::opcode::{
    check_jump, DEFAULT_SCRATCH_BYTES, MAX_CALL_DEPTH, MAX_SCRATCH_BYTES, MAX_STEPS,
    WASM_PAGE_BYTES,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    I64(i64),
    Str(String),
}

impl Value {
    pub fn as_i64(&self) -> Result<i64, String> {
        match self {
            Self::I64(v) => Ok(*v),
            Self::Str(s) => s
                .parse::<i64>()
                .map_err(|_| format!("cannot use string '{s}' as integer")),
        }
    }

    pub fn truthy(&self) -> Result<bool, String> {
        Ok(self.as_i64()? != 0)
    }
}

#[derive(Debug, Clone)]
pub enum Inst {
    Nop,
    Halt,
    PushI64(i64),
    PushStr(u16),
    Pop,
    Dup,
    Swap,
    LoadArg(u8),
    LoadLocal(u8),
    StoreLocal(u8),
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    ShrS,
    ShrU,
    Not,
    TruncI32,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Jmp(usize),
    Jz(usize),
    Jnz(usize),
    Call(u16),
    Ret,
    Enter(u8),
    OpaqueEven,
    SetState(u64),
    Dispatch(u16),
    HostCheck,
    Load8,
    Store8,
    Load64,
    Store64,
    MemSize,
    MemGrow,
    MemCopy,
    MemFill,
    Load32,
    Store32,
}

impl Inst {
    pub fn op(&self) -> Op {
        match self {
            Self::Nop => Op::Nop,
            Self::Halt => Op::Halt,
            Self::PushI64(_) => Op::PushI64,
            Self::PushStr(_) => Op::PushStr,
            Self::Pop => Op::Pop,
            Self::Dup => Op::Dup,
            Self::Swap => Op::Swap,
            Self::LoadArg(_) => Op::LoadArg,
            Self::LoadLocal(_) => Op::LoadLocal,
            Self::StoreLocal(_) => Op::StoreLocal,
            Self::Add => Op::Add,
            Self::Sub => Op::Sub,
            Self::Mul => Op::Mul,
            Self::Div => Op::Div,
            Self::Mod => Op::Mod,
            Self::And => Op::And,
            Self::Or => Op::Or,
            Self::Xor => Op::Xor,
            Self::Shl => Op::Shl,
            Self::ShrS => Op::ShrS,
            Self::ShrU => Op::ShrU,
            Self::Not => Op::Not,
            Self::TruncI32 => Op::TruncI32,
            Self::Eq => Op::Eq,
            Self::Ne => Op::Ne,
            Self::Lt => Op::Lt,
            Self::Gt => Op::Gt,
            Self::Le => Op::Le,
            Self::Ge => Op::Ge,
            Self::Jmp(_) => Op::Jmp,
            Self::Jz(_) => Op::Jz,
            Self::Jnz(_) => Op::Jnz,
            Self::Call(_) => Op::Call,
            Self::Ret => Op::Ret,
            Self::Enter(_) => Op::Enter,
            Self::OpaqueEven => Op::OpaqueEven,
            Self::SetState(_) => Op::SetState,
            Self::Dispatch(_) => Op::Dispatch,
            Self::HostCheck => Op::HostCheck,
            Self::Load8 => Op::Load8,
            Self::Store8 => Op::Store8,
            Self::Load64 => Op::Load64,
            Self::Store64 => Op::Store64,
            Self::MemSize => Op::MemSize,
            Self::MemGrow => Op::MemGrow,
            Self::MemCopy => Op::MemCopy,
            Self::MemFill => Op::MemFill,
            Self::Load32 => Op::Load32,
            Self::Store32 => Op::Store32,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Function {
    pub name: String,
    pub arity: u8,
    pub locals: u8,
    pub code: Vec<Inst>,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub functions: Vec<Function>,
    pub strings: Vec<String>,
    pub dispatch_tables: Vec<Vec<(u64, usize)>>,
    /// Initial linear scratch memory. Empty means a 64 KiB zeroed buffer.
    pub memory: Vec<u8>,
}

impl Program {
    pub fn function_index(&self, name: &str) -> Option<u16> {
        self.functions
            .iter()
            .position(|f| f.name == name)
            .map(|i| i as u16)
    }
}

pub fn initial_memory(program: &Program) -> Result<Vec<u8>, String> {
    if program.memory.len() > MAX_SCRATCH_BYTES {
        return Err("scratch memory exceeds the VM limit".into());
    }
    if program.memory.is_empty() {
        Ok(vec![0u8; DEFAULT_SCRATCH_BYTES])
    } else {
        Ok(program.memory.clone())
    }
}

struct Frame {
    func: u16,
    pc: usize,
    locals: Vec<Value>,
    args: Vec<Value>,
    stack: Vec<Value>,
}

fn make_frame(program: &Program, idx: u16, args: &[Value]) -> Result<Frame, String> {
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
    })
}

/// Execute canonical IR without encryption. Used as the unprotected oracle.
pub fn eval_program(program: &Program, func: &str, args: &[Value]) -> Result<Value, String> {
    let idx = program
        .function_index(func)
        .ok_or_else(|| format!("unknown function '{func}'"))?;
    let mut frames = vec![make_frame(program, idx, args)?];
    let mut memory = initial_memory(program)?;
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps > MAX_STEPS {
            return Err("interpreter step limit exceeded".into());
        }
        let frame_idx = frames.len() - 1;
        let func_idx = frames[frame_idx].func;
        let code_len = program.functions[func_idx as usize].code.len();
        if frames[frame_idx].pc >= code_len {
            let ret = frames[frame_idx].stack.pop().ok_or_else(|| {
                format!(
                    "function '{}' produced no return value",
                    program.functions[func_idx as usize].name
                )
            })?;
            frames.pop();
            if frames.is_empty() {
                return Ok(ret);
            }
            frames.last_mut().unwrap().stack.push(ret);
            continue;
        }
        let pc = frames[frame_idx].pc;
        let inst = program.functions[func_idx as usize].code[pc].clone();
        match inst {
            Inst::Nop | Inst::HostCheck => frames[frame_idx].pc += 1,
            Inst::Halt => return Err("unprotected interpreter halted".into()),
            Inst::PushI64(v) => {
                frames[frame_idx].stack.push(Value::I64(v));
                frames[frame_idx].pc += 1;
            }
            Inst::PushStr(i) => {
                let s = program
                    .strings
                    .get(i as usize)
                    .ok_or_else(|| format!("string index {i} out of range"))?;
                frames[frame_idx].stack.push(Value::Str(s.clone()));
                frames[frame_idx].pc += 1;
            }
            Inst::Pop => {
                frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on pop")?;
                frames[frame_idx].pc += 1;
            }
            Inst::Dup => {
                let v = frames[frame_idx]
                    .stack
                    .last()
                    .cloned()
                    .ok_or("stack underflow on dup")?;
                frames[frame_idx].stack.push(v);
                frames[frame_idx].pc += 1;
            }
            Inst::Swap => {
                let b = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on swap")?;
                let a = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on swap")?;
                frames[frame_idx].stack.push(b);
                frames[frame_idx].stack.push(a);
                frames[frame_idx].pc += 1;
            }
            Inst::LoadArg(i) => {
                let v = frames[frame_idx]
                    .args
                    .get(i as usize)
                    .cloned()
                    .ok_or_else(|| format!("argument {i} missing"))?;
                frames[frame_idx].stack.push(v);
                frames[frame_idx].pc += 1;
            }
            Inst::LoadLocal(i) => {
                let v = frames[frame_idx]
                    .locals
                    .get(i as usize)
                    .cloned()
                    .ok_or_else(|| format!("local {i} missing"))?;
                frames[frame_idx].stack.push(v);
                frames[frame_idx].pc += 1;
            }
            Inst::StoreLocal(i) => {
                let v = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on store")?;
                let slot = frames[frame_idx]
                    .locals
                    .get_mut(i as usize)
                    .ok_or_else(|| format!("local {i} missing"))?;
                *slot = v;
                frames[frame_idx].pc += 1;
            }
            Inst::Add
            | Inst::Sub
            | Inst::Mul
            | Inst::Div
            | Inst::Mod
            | Inst::And
            | Inst::Or
            | Inst::Xor
            | Inst::Shl
            | Inst::ShrS
            | Inst::ShrU => {
                let b = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow")?
                    .as_i64()?;
                let a = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow")?
                    .as_i64()?;
                let r = bin_i64(&inst, a, b)?;
                frames[frame_idx].stack.push(Value::I64(r));
                frames[frame_idx].pc += 1;
            }
            Inst::Not => {
                let a = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on not")?
                    .as_i64()?;
                frames[frame_idx].stack.push(Value::I64(!a));
                frames[frame_idx].pc += 1;
            }
            Inst::TruncI32 => {
                let a = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on trunc")?
                    .as_i64()?;
                frames[frame_idx]
                    .stack
                    .push(Value::I64(i64::from(a as i32)));
                frames[frame_idx].pc += 1;
            }
            Inst::Eq | Inst::Ne | Inst::Lt | Inst::Gt | Inst::Le | Inst::Ge => {
                let b = frames[frame_idx].stack.pop().ok_or("stack underflow")?;
                let a = frames[frame_idx].stack.pop().ok_or("stack underflow")?;
                let r = compare_ir(&inst, &a, &b)?;
                frames[frame_idx].stack.push(Value::I64(i64::from(r)));
                frames[frame_idx].pc += 1;
            }
            Inst::Jmp(t) => {
                frames[frame_idx].pc = check_jump(t, code_len)?;
            }
            Inst::Jz(t) => {
                let v = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on jz")?;
                if !v.truthy()? {
                    frames[frame_idx].pc = check_jump(t, code_len)?;
                } else {
                    frames[frame_idx].pc += 1;
                }
            }
            Inst::Jnz(t) => {
                let v = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on jnz")?;
                if v.truthy()? {
                    frames[frame_idx].pc = check_jump(t, code_len)?;
                } else {
                    frames[frame_idx].pc += 1;
                }
            }
            Inst::Call(fi) => {
                if frames.len() >= MAX_CALL_DEPTH {
                    return Err("call depth limit exceeded".into());
                }
                let callee = program
                    .functions
                    .get(fi as usize)
                    .ok_or_else(|| format!("call target {fi} missing"))?;
                let mut call_args = Vec::new();
                for _ in 0..callee.arity {
                    call_args.push(
                        frames[frame_idx]
                            .stack
                            .pop()
                            .ok_or("stack underflow on call")?,
                    );
                }
                call_args.reverse();
                frames[frame_idx].pc += 1;
                frames.push(make_frame(program, fi, &call_args)?);
            }
            Inst::Ret => {
                let ret = frames[frame_idx].stack.pop().ok_or_else(|| {
                    format!(
                        "function '{}' produced no return value",
                        program.functions[func_idx as usize].name
                    )
                })?;
                frames.pop();
                if frames.is_empty() {
                    return Ok(ret);
                }
                frames.last_mut().unwrap().stack.push(ret);
            }
            Inst::Enter(n) => {
                if frames[frame_idx].locals.len() < n as usize {
                    frames[frame_idx].locals.resize(n as usize, Value::I64(0));
                }
                frames[frame_idx].pc += 1;
            }
            Inst::OpaqueEven => {
                let x = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on opaque")?
                    .as_i64()?;
                let even = x.wrapping_mul(x.wrapping_add(1)) % 2 == 0;
                frames[frame_idx].stack.push(Value::I64(i64::from(even)));
                frames[frame_idx].pc += 1;
            }
            Inst::SetState(_) | Inst::Dispatch(_) => {
                return Err("flattened dispatcher opcodes are runtime-only".into());
            }
            Inst::Load8 => {
                let addr = pop_addr(&mut frames[frame_idx].stack)?;
                let b = mem_load(&memory, addr, 1)?[0];
                frames[frame_idx].stack.push(Value::I64(i64::from(b)));
                frames[frame_idx].pc += 1;
            }
            Inst::Store8 => {
                let val = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on store8")?
                    .as_i64()?;
                let addr = pop_addr(&mut frames[frame_idx].stack)?;
                mem_store(&mut memory, addr, &[val as u8])?;
                frames[frame_idx].pc += 1;
            }
            Inst::Load32 => {
                let addr = pop_addr(&mut frames[frame_idx].stack)?;
                let bytes = mem_load(&memory, addr, 4)?;
                let v = u32::from_le_bytes(bytes.try_into().unwrap());
                frames[frame_idx]
                    .stack
                    .push(Value::I64(i64::from(v as i32)));
                frames[frame_idx].pc += 1;
            }
            Inst::Store32 => {
                let val = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on store32")?
                    .as_i64()?;
                let addr = pop_addr(&mut frames[frame_idx].stack)?;
                mem_store(&mut memory, addr, &(val as u32).to_le_bytes())?;
                frames[frame_idx].pc += 1;
            }
            Inst::Load64 => {
                let addr = pop_addr(&mut frames[frame_idx].stack)?;
                let bytes = mem_load(&memory, addr, 8)?;
                let v = i64::from_le_bytes(bytes.try_into().unwrap());
                frames[frame_idx].stack.push(Value::I64(v));
                frames[frame_idx].pc += 1;
            }
            Inst::Store64 => {
                let val = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on store64")?
                    .as_i64()?;
                let addr = pop_addr(&mut frames[frame_idx].stack)?;
                mem_store(&mut memory, addr, &val.to_le_bytes())?;
                frames[frame_idx].pc += 1;
            }
            Inst::MemSize => {
                frames[frame_idx]
                    .stack
                    .push(Value::I64(memory.len() as i64));
                frames[frame_idx].pc += 1;
            }
            Inst::MemGrow => {
                let pages = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on mem_grow")?
                    .as_i64()?;
                let old = mem_grow(&mut memory, pages)?;
                frames[frame_idx].stack.push(Value::I64(old));
                frames[frame_idx].pc += 1;
            }
            Inst::MemCopy => {
                let n = pop_usize(&mut frames[frame_idx].stack, "mem_copy length")?;
                let src = pop_addr(&mut frames[frame_idx].stack)?;
                let dst = pop_addr(&mut frames[frame_idx].stack)?;
                mem_copy(&mut memory, dst, src, n)?;
                frames[frame_idx].pc += 1;
            }
            Inst::MemFill => {
                let n = pop_usize(&mut frames[frame_idx].stack, "mem_fill length")?;
                let val = frames[frame_idx]
                    .stack
                    .pop()
                    .ok_or("stack underflow on mem_fill")?
                    .as_i64()?;
                let dst = pop_addr(&mut frames[frame_idx].stack)?;
                mem_fill(&mut memory, dst, val as u8, n)?;
                frames[frame_idx].pc += 1;
            }
        }
    }
}

pub fn bin_i64(op: &Inst, a: i64, b: i64) -> Result<i64, String> {
    Ok(match op {
        Inst::Add => a.wrapping_add(b),
        Inst::Sub => a.wrapping_sub(b),
        Inst::Mul => a.wrapping_mul(b),
        Inst::Div => {
            if b == 0 {
                return Err("division by zero".into());
            }
            a.wrapping_div(b)
        }
        Inst::Mod => {
            if b == 0 {
                return Err("modulo by zero".into());
            }
            a.wrapping_rem(b)
        }
        Inst::And => a & b,
        Inst::Or => a | b,
        Inst::Xor => a ^ b,
        Inst::Shl => a.wrapping_shl((b as u32) & 63),
        Inst::ShrS => a.wrapping_shr((b as u32) & 63),
        Inst::ShrU => ((a as u64).wrapping_shr((b as u32) & 63)) as i64,
        _ => return Err("invalid binary op".into()),
    })
}

pub fn pop_addr(stack: &mut Vec<Value>) -> Result<usize, String> {
    let v = stack.pop().ok_or("stack underflow on address")?.as_i64()?;
    if v < 0 {
        return Err("negative scratch-memory address".into());
    }
    usize::try_from(v).map_err(|_| "scratch-memory address overflow".into())
}

pub fn pop_usize(stack: &mut Vec<Value>, what: &str) -> Result<usize, String> {
    let v = stack
        .pop()
        .ok_or_else(|| format!("stack underflow on {what}"))?
        .as_i64()?;
    if v < 0 {
        return Err(format!("{what} is negative"));
    }
    usize::try_from(v).map_err(|_| format!("{what} overflow"))
}

pub fn mem_load(memory: &[u8], addr: usize, n: usize) -> Result<&[u8], String> {
    let end = addr
        .checked_add(n)
        .ok_or("scratch-memory address overflow")?;
    memory
        .get(addr..end)
        .ok_or_else(|| format!("scratch-memory load out of bounds at {addr}+{n}"))
}

pub fn mem_store(memory: &mut [u8], addr: usize, bytes: &[u8]) -> Result<(), String> {
    let end = addr
        .checked_add(bytes.len())
        .ok_or("scratch-memory address overflow")?;
    let slot = memory.get_mut(addr..end).ok_or_else(|| {
        format!(
            "scratch-memory store out of bounds at {addr}+{}",
            bytes.len()
        )
    })?;
    slot.copy_from_slice(bytes);
    Ok(())
}

pub fn mem_grow(memory: &mut Vec<u8>, pages: i64) -> Result<i64, String> {
    if pages < 0 {
        return Err("memory.grow pages must be non-negative".into());
    }
    let old_pages = (memory.len() / WASM_PAGE_BYTES) as i64;
    let add = usize::try_from(pages).map_err(|_| "memory.grow overflow")?;
    let new_len = memory
        .len()
        .checked_add(add.saturating_mul(WASM_PAGE_BYTES))
        .ok_or("memory.grow overflow")?;
    if new_len > MAX_SCRATCH_BYTES {
        return Ok(-1);
    }
    memory.resize(new_len, 0);
    Ok(old_pages)
}

pub fn mem_copy(memory: &mut [u8], dst: usize, src: usize, n: usize) -> Result<(), String> {
    let src_end = src.checked_add(n).ok_or("mem_copy overflow")?;
    let dst_end = dst.checked_add(n).ok_or("mem_copy overflow")?;
    if src_end > memory.len() || dst_end > memory.len() {
        return Err("scratch-memory copy out of bounds".into());
    }
    memory.copy_within(src..src_end, dst);
    Ok(())
}

pub fn mem_fill(memory: &mut [u8], dst: usize, val: u8, n: usize) -> Result<(), String> {
    let end = dst.checked_add(n).ok_or("mem_fill overflow")?;
    let slot = memory
        .get_mut(dst..end)
        .ok_or("scratch-memory fill out of bounds")?;
    slot.fill(val);
    Ok(())
}

fn compare_ir(op: &Inst, a: &Value, b: &Value) -> Result<bool, String> {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => Ok(match op {
            Inst::Eq => x == y,
            Inst::Ne => x != y,
            Inst::Lt => x < y,
            Inst::Gt => x > y,
            Inst::Le => x <= y,
            Inst::Ge => x >= y,
            _ => return Err("invalid comparison".into()),
        }),
        _ => {
            let x = a.as_i64()?;
            let y = b.as_i64()?;
            Ok(match op {
                Inst::Eq => x == y,
                Inst::Ne => x != y,
                Inst::Lt => x < y,
                Inst::Gt => x > y,
                Inst::Le => x <= y,
                Inst::Ge => x >= y,
                _ => return Err("invalid comparison".into()),
            })
        }
    }
}

pub fn intern_string(strings: &mut Vec<String>, value: &str) -> u16 {
    if let Some(i) = strings.iter().position(|s| s == value) {
        return i as u16;
    }
    let i = strings.len() as u16;
    strings.push(value.to_string());
    i
}

pub fn bind_names(program: &Program) -> BTreeMap<String, u16> {
    program
        .functions
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.clone(), i as u16))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jump_past_end_is_an_error_not_a_return() {
        let program = Program {
            functions: vec![Function {
                name: "main".into(),
                arity: 0,
                locals: 0,
                code: vec![Inst::PushI64(1), Inst::Jmp(99)],
            }],
            strings: Vec::new(),
            dispatch_tables: Vec::new(),
            memory: Vec::new(),
        };
        let err = eval_program(&program, "main", &[]).unwrap_err();
        assert!(err.contains("out of range"), "{err}");
    }

    #[test]
    fn jump_to_code_len_returns_stack_value() {
        let program = Program {
            functions: vec![Function {
                name: "main".into(),
                arity: 0,
                locals: 0,
                code: vec![Inst::PushI64(7), Inst::Jmp(2)],
            }],
            strings: Vec::new(),
            dispatch_tables: Vec::new(),
            memory: Vec::new(),
        };
        assert_eq!(eval_program(&program, "main", &[]).unwrap(), Value::I64(7));
    }
}
