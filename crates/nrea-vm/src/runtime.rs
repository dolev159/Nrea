//! Decoded-bytecode interpreter for flattened, integrity-checked modules.

use crate::compile::{decode_function, DecodedInst, EncodedProgram};
use crate::guards::enforce_runtime;
use crate::ir::Value;

#[derive(Default)]
pub struct RunOptions {
    pub strict_debugger: bool,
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
    run_function(program, idx as u16, args, options)
}

fn run_function(
    program: &EncodedProgram,
    idx: u16,
    args: &[Value],
    options: &RunOptions,
) -> Result<Value, String> {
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
    let decoded = decode_function(func, &program.map, &program.seed)?;
    let mut locals = vec![Value::I64(0); func.locals.max(func.arity) as usize];
    for (i, arg) in args.iter().enumerate() {
        if i < locals.len() {
            locals[i] = arg.clone();
        }
    }
    let mut stack: Vec<Value> = Vec::new();
    let mut pc = 0usize;
    let mut steps = 0usize;
    const MAX_STEPS: usize = 2_000_000;
    while pc < decoded.len() {
        steps += 1;
        if steps > MAX_STEPS {
            return Err("interpreter step limit exceeded".into());
        }
        match &decoded[pc] {
            DecodedInst::Nop => pc += 1,
            DecodedInst::HostCheck => {
                enforce_runtime(options.strict_debugger)?;
                pc += 1;
            }
            DecodedInst::Halt => {
                return Err("protected module halted".into());
            }
            DecodedInst::PushI64(v) => {
                stack.push(Value::I64(*v));
                pc += 1;
            }
            DecodedInst::PushStr(i) => {
                let s = program
                    .strings
                    .get(*i as usize)
                    .ok_or_else(|| format!("string index {i} out of range"))?;
                stack.push(Value::Str(s.clone()));
                pc += 1;
            }
            DecodedInst::Pop => {
                stack.pop().ok_or("stack underflow on pop")?;
                pc += 1;
            }
            DecodedInst::Dup => {
                let v = stack.last().cloned().ok_or("stack underflow on dup")?;
                stack.push(v);
                pc += 1;
            }
            DecodedInst::Swap => {
                let b = stack.pop().ok_or("stack underflow on swap")?;
                let a = stack.pop().ok_or("stack underflow on swap")?;
                stack.push(b);
                stack.push(a);
                pc += 1;
            }
            DecodedInst::LoadArg(i) => {
                let v = args
                    .get(*i as usize)
                    .cloned()
                    .ok_or_else(|| format!("argument {i} missing"))?;
                stack.push(v);
                pc += 1;
            }
            DecodedInst::LoadLocal(i) => {
                let v = locals
                    .get(*i as usize)
                    .cloned()
                    .ok_or_else(|| format!("local {i} missing"))?;
                stack.push(v);
                pc += 1;
            }
            DecodedInst::StoreLocal(i) => {
                let v = stack.pop().ok_or("stack underflow on store")?;
                let slot = locals
                    .get_mut(*i as usize)
                    .ok_or_else(|| format!("local {i} missing"))?;
                *slot = v;
                pc += 1;
            }
            DecodedInst::Add
            | DecodedInst::Sub
            | DecodedInst::Mul
            | DecodedInst::Div
            | DecodedInst::Mod => {
                let b = stack.pop().ok_or("stack underflow")?.as_i64()?;
                let a = stack.pop().ok_or("stack underflow")?.as_i64()?;
                let r = match decoded[pc] {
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
                    _ => unreachable!(),
                };
                stack.push(Value::I64(r));
                pc += 1;
            }
            DecodedInst::Eq
            | DecodedInst::Ne
            | DecodedInst::Lt
            | DecodedInst::Gt
            | DecodedInst::Le
            | DecodedInst::Ge => {
                let b = stack.pop().ok_or("stack underflow")?;
                let a = stack.pop().ok_or("stack underflow")?;
                let r = compare(&decoded[pc], &a, &b)?;
                stack.push(Value::I64(i64::from(r)));
                pc += 1;
            }
            DecodedInst::Jmp(t) => pc = *t,
            DecodedInst::Jz(t) => {
                let v = stack.pop().ok_or("stack underflow on jz")?;
                if !v.truthy()? {
                    pc = *t;
                } else {
                    pc += 1;
                }
            }
            DecodedInst::Jnz(t) => {
                let v = stack.pop().ok_or("stack underflow on jnz")?;
                if v.truthy()? {
                    pc = *t;
                } else {
                    pc += 1;
                }
            }
            DecodedInst::Call(fi) => {
                let callee = program
                    .functions
                    .get(*fi as usize)
                    .ok_or_else(|| format!("call target {fi} missing"))?;
                let mut call_args = Vec::new();
                for _ in 0..callee.arity {
                    call_args.push(stack.pop().ok_or("stack underflow on call")?);
                }
                call_args.reverse();
                let ret = run_function(program, *fi, &call_args, options)?;
                stack.push(ret);
                pc += 1;
            }
            DecodedInst::Ret => break,
            DecodedInst::Enter(n) => {
                if locals.len() < *n as usize {
                    locals.resize(*n as usize, Value::I64(0));
                }
                pc += 1;
            }
            DecodedInst::OpaqueEven => {
                let x = stack.pop().ok_or("stack underflow on opaque")?.as_i64()?;
                let even = x.wrapping_mul(x.wrapping_add(1)) % 2 == 0;
                stack.push(Value::I64(i64::from(even)));
                pc += 1;
            }
            DecodedInst::SetState(v) => {
                stack.push(Value::I64(*v as i64));
                pc += 1;
            }
            DecodedInst::Dispatch(table) => {
                let state = stack.pop().ok_or("stack underflow on dispatch")?.as_i64()? as u64;
                let entries = program
                    .dispatch_tables
                    .get(*table as usize)
                    .ok_or_else(|| format!("dispatch table {table} missing"))?;
                let target = entries
                    .iter()
                    .find(|(id, _)| *id == state)
                    .map(|(_, pc)| *pc as usize)
                    .ok_or_else(|| format!("unknown dispatcher state {state}"))?;
                pc = target;
            }
        }
    }
    stack
        .pop()
        .ok_or_else(|| format!("function '{}' produced no return value", func.name))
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
