//! Canonical IR, unprotected interpreter, and bytecode assembly.

use crate::opcode::Op;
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
}

impl Program {
    pub fn function_index(&self, name: &str) -> Option<u16> {
        self.functions
            .iter()
            .position(|f| f.name == name)
            .map(|i| i as u16)
    }
}

/// Execute canonical IR without encryption. Used as the unprotected oracle.
pub fn eval_program(program: &Program, func: &str, args: &[Value]) -> Result<Value, String> {
    let idx = program
        .function_index(func)
        .ok_or_else(|| format!("unknown function '{func}'"))?;
    eval_function(program, idx, args)
}

fn eval_function(program: &Program, idx: u16, args: &[Value]) -> Result<Value, String> {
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
    let mut stack: Vec<Value> = Vec::new();
    let mut pc = 0usize;
    let mut steps = 0usize;
    const MAX_STEPS: usize = 1_000_000;
    while pc < func.code.len() {
        steps += 1;
        if steps > MAX_STEPS {
            return Err("interpreter step limit exceeded".into());
        }
        match &func.code[pc] {
            Inst::Nop | Inst::HostCheck => pc += 1,
            Inst::Halt => break,
            Inst::PushI64(v) => {
                stack.push(Value::I64(*v));
                pc += 1;
            }
            Inst::PushStr(i) => {
                let s = program
                    .strings
                    .get(*i as usize)
                    .ok_or_else(|| format!("string index {i} out of range"))?;
                stack.push(Value::Str(s.clone()));
                pc += 1;
            }
            Inst::Pop => {
                stack.pop().ok_or("stack underflow on pop")?;
                pc += 1;
            }
            Inst::Dup => {
                let v = stack.last().cloned().ok_or("stack underflow on dup")?;
                stack.push(v);
                pc += 1;
            }
            Inst::Swap => {
                let b = stack.pop().ok_or("stack underflow on swap")?;
                let a = stack.pop().ok_or("stack underflow on swap")?;
                stack.push(b);
                stack.push(a);
                pc += 1;
            }
            Inst::LoadArg(i) => {
                let v = args
                    .get(*i as usize)
                    .cloned()
                    .ok_or_else(|| format!("argument {i} missing"))?;
                stack.push(v);
                pc += 1;
            }
            Inst::LoadLocal(i) => {
                let v = locals
                    .get(*i as usize)
                    .cloned()
                    .ok_or_else(|| format!("local {i} missing"))?;
                stack.push(v);
                pc += 1;
            }
            Inst::StoreLocal(i) => {
                let v = stack.pop().ok_or("stack underflow on store")?;
                let slot = locals
                    .get_mut(*i as usize)
                    .ok_or_else(|| format!("local {i} missing"))?;
                *slot = v;
                pc += 1;
            }
            Inst::Add | Inst::Sub | Inst::Mul | Inst::Div | Inst::Mod => {
                let b = stack.pop().ok_or("stack underflow")?.as_i64()?;
                let a = stack.pop().ok_or("stack underflow")?.as_i64()?;
                let r = match &func.code[pc] {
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
                    _ => unreachable!(),
                };
                stack.push(Value::I64(r));
                pc += 1;
            }
            Inst::Eq | Inst::Ne | Inst::Lt | Inst::Gt | Inst::Le | Inst::Ge => {
                let b = stack.pop().ok_or("stack underflow")?;
                let a = stack.pop().ok_or("stack underflow")?;
                let r = compare(&func.code[pc], &a, &b)?;
                stack.push(Value::I64(i64::from(r)));
                pc += 1;
            }
            Inst::Jmp(t) => pc = *t,
            Inst::Jz(t) => {
                let v = stack.pop().ok_or("stack underflow on jz")?;
                if !v.truthy()? {
                    pc = *t;
                } else {
                    pc += 1;
                }
            }
            Inst::Jnz(t) => {
                let v = stack.pop().ok_or("stack underflow on jnz")?;
                if v.truthy()? {
                    pc = *t;
                } else {
                    pc += 1;
                }
            }
            Inst::Call(fi) => {
                let callee = program
                    .functions
                    .get(*fi as usize)
                    .ok_or_else(|| format!("call target {fi} missing"))?;
                let mut call_args = Vec::new();
                for _ in 0..callee.arity {
                    call_args.push(stack.pop().ok_or("stack underflow on call")?);
                }
                call_args.reverse();
                let ret = eval_function(program, *fi, &call_args)?;
                stack.push(ret);
                pc += 1;
            }
            Inst::Ret => break,
            Inst::Enter(n) => {
                if locals.len() < *n as usize {
                    locals.resize(*n as usize, Value::I64(0));
                }
                pc += 1;
            }
            Inst::OpaqueEven => {
                let x = stack.pop().ok_or("stack underflow on opaque")?.as_i64()?;
                let even = x.wrapping_mul(x.wrapping_add(1)) % 2 == 0;
                stack.push(Value::I64(i64::from(even)));
                pc += 1;
            }
            Inst::SetState(_) | Inst::Dispatch(_) => {
                return Err("flattened dispatcher opcodes are runtime-only".into());
            }
        }
    }
    stack
        .pop()
        .ok_or_else(|| format!("function '{}' produced no return value", func.name))
}

fn compare(op: &Inst, a: &Value, b: &Value) -> Result<bool, String> {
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
