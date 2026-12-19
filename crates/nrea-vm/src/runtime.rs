//! Hybrid stack/register interpreter with a flattened dispatcher.

use crate::module::VmModule;
use crate::opcode::{Op, OpcodeMap};
use crate::value::{values_equal, Value};

const MAX_STEPS: u64 = 1_000_000;
const STACK_LIMIT: usize = 1024;
const REGISTER_COUNT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Fetch,
    Decode,
    Execute,
    Halt,
}

struct VmState {
    stack: Vec<Value>,
    regs: [Value; REGISTER_COUNT],
    pc: usize,
    steps: u64,
    frames: Vec<usize>,
    halt: bool,
    integrity_ok: bool,
}

impl VmState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            regs: std::array::from_fn(|_| Value::Int(0)),
            pc: 0,
            steps: 0,
            frames: Vec::new(),
            halt: false,
            integrity_ok: true,
        }
    }

    fn push(&mut self, v: Value) -> Result<(), String> {
        if self.stack.len() >= STACK_LIMIT {
            return Err("VM stack overflow".into());
        }
        self.stack.push(v);
        Ok(())
    }

    fn pop(&mut self) -> Result<Value, String> {
        self.stack.pop().ok_or_else(|| "VM stack underflow".into())
    }
}

fn opaque_always_true(pc: usize, steps: u64) -> bool {
    // Depends on runtime state so a static folder cannot drop the branch.
    let mix = std::hint::black_box(
        (pc as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ steps.rotate_left(7),
    );
    mix.wrapping_add(1) != mix
}

fn read_u8(code: &[u8], pc: &mut usize) -> Result<u8, String> {
    if *pc >= code.len() {
        return Err("truncated bytecode operand".into());
    }
    let v = code[*pc];
    *pc += 1;
    Ok(v)
}

fn read_u16(code: &[u8], pc: &mut usize) -> Result<u16, String> {
    if *pc + 2 > code.len() {
        return Err("truncated bytecode operand".into());
    }
    let v = u16::from_le_bytes([code[*pc], code[*pc + 1]]);
    *pc += 2;
    Ok(v)
}

fn read_i64(code: &[u8], pc: &mut usize) -> Result<i64, String> {
    if *pc + 8 > code.len() {
        return Err("truncated bytecode operand".into());
    }
    let v = i64::from_le_bytes(code[*pc..*pc + 8].try_into().map_err(|_| "i64 operand")?);
    *pc += 8;
    Ok(v)
}

/// Execute a named entry point. Arguments are pushed left-to-right.
pub fn execute(module: &VmModule, entry: &str, args: &[Value]) -> Result<Value, String> {
    let map = OpcodeMap::from_decode_table(module.decode_table)?;
    let (_, offset, arity) = module
        .entries
        .iter()
        .find(|(name, _, _)| name == entry)
        .ok_or_else(|| format!("unknown entry point '{entry}'"))?;
    if args.len() != *arity as usize {
        return Err(format!(
            "entry '{entry}' expects {arity} argument(s), got {}",
            args.len()
        ));
    }
    let mut state = VmState::new();
    for a in args {
        state.push(a.clone())?;
    }
    state.pc = *offset as usize;
    run_loop(&mut state, module, &map)?;
    state.pop()
}

fn run_loop(state: &mut VmState, module: &VmModule, map: &OpcodeMap) -> Result<(), String> {
    let mut block = Block::Fetch;
    let mut wire = 0u8;
    let mut op = Op::Nop;
    while !state.halt {
        if !opaque_always_true(state.pc, state.steps) {
            return Err("opaque predicate failed".into());
        }
        match block {
            Block::Fetch => {
                if state.pc >= module.code.len() {
                    return Err("instruction pointer left the bytecode".into());
                }
                wire = module.code[state.pc];
                state.pc += 1;
                block = Block::Decode;
            }
            Block::Decode => {
                op = map
                    .decode_byte(wire)
                    .ok_or_else(|| format!("illegal opcode byte {wire}"))?;
                block = Block::Execute;
            }
            Block::Execute => {
                dispatch(state, module, op)?;
                state.steps += 1;
                if state.steps > MAX_STEPS {
                    return Err("VM step limit exceeded".into());
                }
                block = if state.halt {
                    Block::Halt
                } else {
                    Block::Fetch
                };
            }
            Block::Halt => break,
        }
    }
    Ok(())
}

fn dispatch(state: &mut VmState, module: &VmModule, op: Op) -> Result<(), String> {
    // Control-flow flattening: every opcode is reached through this single match.
    match op {
        Op::Nop => {}
        Op::Halt => {
            state.halt = true;
        }
        Op::PushI64 => {
            let n = read_i64(&module.code, &mut state.pc)?;
            state.push(Value::Int(n))?;
        }
        Op::PushConst => {
            let idx = read_u16(&module.code, &mut state.pc)? as usize;
            let v = module
                .constants
                .get(idx)
                .cloned()
                .ok_or_else(|| format!("constant index {idx} out of range"))?;
            state.push(v)?;
        }
        Op::PushStr => {
            let idx = read_u16(&module.code, &mut state.pc)? as usize;
            let s = module
                .strings
                .get(idx)
                .cloned()
                .ok_or_else(|| format!("string index {idx} out of range"))?;
            state.push(Value::Str(s))?;
        }
        Op::Pop => {
            state.pop()?;
        }
        Op::Dup => {
            let v = state
                .stack
                .last()
                .cloned()
                .ok_or_else(|| "VM stack underflow".to_string())?;
            state.push(v)?;
        }
        Op::Add | Op::Sub | Op::Mul | Op::Xor => {
            let r = state.pop()?.as_i64()?;
            let l = state.pop()?.as_i64()?;
            let n = match op {
                Op::Add => l.wrapping_add(r),
                Op::Sub => l.wrapping_sub(r),
                Op::Mul => l.wrapping_mul(r),
                _ => l ^ r,
            };
            state.push(Value::Int(n))?;
        }
        Op::And => {
            let r = state.pop()?;
            let l = state.pop()?;
            state.push(Value::Bool(l.truthy() && r.truthy()))?;
        }
        Op::Or => {
            let r = state.pop()?;
            let l = state.pop()?;
            state.push(Value::Bool(l.truthy() || r.truthy()))?;
        }
        Op::Not => {
            let v = state.pop()?;
            state.push(Value::Bool(!v.truthy()))?;
        }
        Op::Eq | Op::Ne => {
            let r = state.pop()?;
            let l = state.pop()?;
            let eq = values_equal(&l, &r);
            state.push(Value::Bool(if op == Op::Eq { eq } else { !eq }))?;
        }
        Op::Lt | Op::Le | Op::Gt | Op::Ge => {
            let r = state.pop()?.as_i64()?;
            let l = state.pop()?.as_i64()?;
            let b = match op {
                Op::Lt => l < r,
                Op::Le => l <= r,
                Op::Gt => l > r,
                _ => l >= r,
            };
            state.push(Value::Bool(b))?;
        }
        Op::Jmp => {
            let addr = read_u16(&module.code, &mut state.pc)? as usize;
            state.pc = addr;
        }
        Op::Jz => {
            let addr = read_u16(&module.code, &mut state.pc)? as usize;
            if !state.pop()?.truthy() {
                state.pc = addr;
            }
        }
        Op::Jnz => {
            let addr = read_u16(&module.code, &mut state.pc)? as usize;
            if state.pop()?.truthy() {
                state.pc = addr;
            }
        }
        Op::Load => {
            let r = read_u8(&module.code, &mut state.pc)? as usize;
            if r >= REGISTER_COUNT {
                return Err(format!("register {r} out of range"));
            }
            state.push(state.regs[r].clone())?;
        }
        Op::Store => {
            let r = read_u8(&module.code, &mut state.pc)? as usize;
            if r >= REGISTER_COUNT {
                return Err(format!("register {r} out of range"));
            }
            state.regs[r] = state.pop()?;
        }
        Op::Call => {
            let addr = read_u16(&module.code, &mut state.pc)? as usize;
            state.frames.push(state.pc);
            state.pc = addr;
        }
        Op::Ret => {
            if let Some(ret) = state.frames.pop() {
                state.pc = ret;
            } else {
                state.halt = true;
            }
        }
        Op::Sha256Eq => {
            let expected = state.pop()?;
            let value = state.pop()?;
            let expected_hex = match &expected {
                Value::Str(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    s.to_ascii_lowercase()
                }
                other => other.sha256_hex(),
            };
            state.push(Value::Bool(value.sha256_hex() == expected_hex))?;
        }
        Op::Opaque => {
            if !opaque_always_true(state.pc, state.steps) {
                return Err("opaque predicate failed".into());
            }
        }
        Op::CheckIntegrity => {
            if !state.integrity_ok {
                return Err("runtime integrity check failed".into());
            }
        }
    }
    Ok(())
}
