//! Lower IR to encoded bytecode with opaque predicates, flattening, and a random opcode map.

use crate::ir::{Function, Inst, Program};
use crate::opcode::{xor_imm64, Op, OpcodeMap};
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};

#[derive(Debug, Clone)]
pub struct EncodedProgram {
    pub seed: [u8; 32],
    pub map: OpcodeMap,
    pub functions: Vec<EncodedFunction>,
    pub strings: Vec<String>,
    pub dispatch_tables: Vec<Vec<(u64, u32)>>,
    pub memory: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EncodedFunction {
    pub name: String,
    pub arity: u8,
    pub locals: u8,
    pub code: Vec<u8>,
}

pub fn encode_program(program: &Program) -> Result<EncodedProgram, String> {
    let mut seed = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut seed);
    let map = OpcodeMap::random();
    let mut dispatch_tables = Vec::new();
    let mut functions = Vec::new();
    for func in &program.functions {
        let with_opaque = insert_opaque_predicates(func);
        let flattened = flatten_function(&with_opaque, &mut dispatch_tables)?;
        let code = assemble(&flattened, &map, &seed)?;
        functions.push(EncodedFunction {
            name: func.name.clone(),
            arity: func.arity,
            locals: flattened.locals.max(1),
            code,
        });
    }
    Ok(EncodedProgram {
        seed,
        map,
        functions,
        strings: program.strings.clone(),
        dispatch_tables,
        memory: program.memory.clone(),
    })
}

fn flatten_function(
    func: &Function,
    tables: &mut Vec<Vec<(u64, u32)>>,
) -> Result<Function, String> {
    if func.code.is_empty() {
        return Err(format!("function '{}' has empty body", func.name));
    }
    // Split into basic blocks at jump targets and after jumps/returns.
    let mut leaders = vec![false; func.code.len()];
    leaders[0] = true;
    for (i, inst) in func.code.iter().enumerate() {
        match inst {
            Inst::Jmp(t) | Inst::Jz(t) | Inst::Jnz(t) => {
                if *t < leaders.len() {
                    leaders[*t] = true;
                }
                if i + 1 < leaders.len() {
                    leaders[i + 1] = true;
                }
            }
            Inst::Ret | Inst::Halt if i + 1 < leaders.len() => {
                leaders[i + 1] = true;
            }
            _ => {}
        }
    }
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (i, is_leader) in leaders.iter().enumerate().skip(1) {
        if *is_leader {
            blocks.push((start, i));
            start = i;
        }
    }
    blocks.push((start, func.code.len()));

    let mut state_ids = Vec::new();
    let mut rng = UnwrapErr(SysRng);
    for _ in 0..blocks.len() {
        let mut id = rng.next_u64() | 1;
        while state_ids.contains(&id) {
            id = rng.next_u64() | 1;
        }
        state_ids.push(id);
    }

    let table_index = tables.len() as u16;
    let mut new_code = Vec::new();
    // local  ? use a dedicated state local at the end
    let state_local = func.locals;
    new_code.push(Inst::Enter(state_local.saturating_add(1)));
    new_code.push(Inst::HostCheck);
    new_code.push(Inst::PushI64(state_ids[0] as i64));
    new_code.push(Inst::StoreLocal(state_local));
    let dispatcher_pc = new_code.len();
    new_code.push(Inst::LoadLocal(state_local));
    new_code.push(Inst::Dispatch(table_index));

    let mut block_pc = Vec::new();
    let mut patches: Vec<(usize, usize)> = Vec::new(); // (inst index in new_code that stores next state, target old pc)

    for (bi, (bstart, bend)) in blocks.iter().enumerate() {
        block_pc.push(new_code.len());
        let mut i = *bstart;
        while i < *bend {
            match &func.code[i] {
                Inst::Enter(_) | Inst::HostCheck => {}
                Inst::Jmp(t) => {
                    patches.push((new_code.len(), *t));
                    new_code.push(Inst::PushI64(0));
                    new_code.push(Inst::StoreLocal(state_local));
                    new_code.push(Inst::Jmp(dispatcher_pc));
                }
                Inst::Jz(t) => {
                    // if cond == 0 goto t else fallthrough
                    let jnz_at = new_code.len();
                    new_code.push(Inst::Jnz(0));
                    patches.push((new_code.len(), *t));
                    new_code.push(Inst::PushI64(0));
                    new_code.push(Inst::StoreLocal(state_local));
                    new_code.push(Inst::Jmp(dispatcher_pc));
                    let fall = new_code.len();
                    new_code[jnz_at] = Inst::Jnz(fall);
                    let next_old = i + 1;
                    patches.push((new_code.len(), next_old));
                    new_code.push(Inst::PushI64(0));
                    new_code.push(Inst::StoreLocal(state_local));
                    new_code.push(Inst::Jmp(dispatcher_pc));
                }
                Inst::Jnz(t) => {
                    let jz_at = new_code.len();
                    new_code.push(Inst::Jz(0));
                    patches.push((new_code.len(), *t));
                    new_code.push(Inst::PushI64(0));
                    new_code.push(Inst::StoreLocal(state_local));
                    new_code.push(Inst::Jmp(dispatcher_pc));
                    let fall = new_code.len();
                    new_code[jz_at] = Inst::Jz(fall);
                    patches.push((new_code.len(), i + 1));
                    new_code.push(Inst::PushI64(0));
                    new_code.push(Inst::StoreLocal(state_local));
                    new_code.push(Inst::Jmp(dispatcher_pc));
                }
                Inst::Ret | Inst::Halt => new_code.push(func.code[i].clone()),
                other => new_code.push(other.clone()),
            }
            i += 1;
        }
        // If block falls through without a terminator, jump to next block or return.
        let last = func.code.get(bend.saturating_sub(1));
        let terminated = matches!(
            last,
            Some(Inst::Jmp(_) | Inst::Jz(_) | Inst::Jnz(_) | Inst::Ret | Inst::Halt)
        );
        if !terminated {
            let next_old = *bend;
            if next_old >= func.code.len() {
                new_code.push(Inst::Ret);
            } else {
                patches.push((new_code.len(), next_old));
                new_code.push(Inst::PushI64(0));
                new_code.push(Inst::StoreLocal(state_local));
                new_code.push(Inst::Jmp(dispatcher_pc));
            }
        }
        let _ = bi;
    }

    // Map old pc -> state id of the block that starts at or contains? We need the block whose start == target, or the block containing target.
    let mut table = Vec::new();
    for (bi, pc) in block_pc.iter().enumerate() {
        table.push((state_ids[bi], *pc as u32));
    }
    tables.push(table);

    for (push_at, old_target) in patches {
        let state = state_for_pc(&blocks, &state_ids, old_target)?;
        new_code[push_at] = Inst::PushI64(state as i64);
    }

    Ok(Function {
        name: func.name.clone(),
        arity: func.arity,
        locals: state_local.saturating_add(1),
        code: new_code,
    })
}

fn state_for_pc(blocks: &[(usize, usize)], ids: &[u64], pc: usize) -> Result<u64, String> {
    for (i, (start, end)) in blocks.iter().enumerate() {
        if pc == *start || (pc > *start && pc < *end) {
            return Ok(ids[i]);
        }
    }
    if pc == blocks.last().map(|b| b.1).unwrap_or(0) {
        return Ok(*ids.last().unwrap_or(&1));
    }
    Err(format!("flatten: no block for pc {pc}"))
}

fn insert_opaque_predicates(func: &Function) -> Function {
    let mut code = Vec::new();
    let mut map_pc = vec![0usize; func.code.len() + 1];
    // Indices of original jumps after insertion; opaque Jnz targets are already
    // absolute in the new stream and must not be remapped a second time.
    let mut original_jumps = Vec::new();
    for (i, inst) in func.code.iter().enumerate() {
        map_pc[i] = code.len();
        match inst {
            Inst::Jz(_) | Inst::Jnz(_) | Inst::Jmp(_) | Inst::Dispatch(_) => {
                // opaque: push 7; opaque_even; jnz continue; halt
                code.push(Inst::PushI64(7));
                code.push(Inst::OpaqueEven);
                let jnz_at = code.len();
                code.push(Inst::Jnz(0));
                code.push(Inst::Halt);
                let cont = code.len();
                code[jnz_at] = Inst::Jnz(cont);
                original_jumps.push(code.len());
                code.push(inst.clone());
            }
            other => code.push(other.clone()),
        }
    }
    map_pc[func.code.len()] = code.len();
    for idx in original_jumps {
        match &mut code[idx] {
            Inst::Jmp(t) | Inst::Jz(t) | Inst::Jnz(t) if *t < map_pc.len() => {
                *t = map_pc[*t];
            }
            _ => {}
        }
    }
    Function {
        name: func.name.clone(),
        arity: func.arity,
        locals: func.locals,
        code,
    }
}

fn assemble(func: &Function, map: &OpcodeMap, seed: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for inst in &func.code {
        let op = inst.op();
        let wire_pc = out.len();
        out.push(map.encode_op(op));
        match inst {
            Inst::PushI64(v) => {
                let enc = xor_imm64(*v as u64, seed, wire_pc);
                out.extend_from_slice(&enc.to_le_bytes());
            }
            Inst::PushStr(i) | Inst::Call(i) | Inst::Dispatch(i) => {
                let enc = xor_imm64(u64::from(*i), seed, wire_pc) as u16;
                out.extend_from_slice(&enc.to_le_bytes());
            }
            Inst::LoadArg(i) | Inst::LoadLocal(i) | Inst::StoreLocal(i) | Inst::Enter(i) => {
                out.push(*i ^ (imm_byte(seed, wire_pc)));
            }
            Inst::Jmp(t) | Inst::Jz(t) | Inst::Jnz(t) => {
                if *t > func.code.len() {
                    return Err(format!("jump target {t} out of range"));
                }
                let enc = xor_imm64(*t as u64, seed, wire_pc);
                out.extend_from_slice(&enc.to_le_bytes());
            }
            Inst::SetState(v) => {
                let enc = xor_imm64(*v, seed, wire_pc);
                out.extend_from_slice(&enc.to_le_bytes());
            }
            _ => {}
        }
    }
    Ok(out)
}

fn imm_byte(seed: &[u8; 32], pc: usize) -> u8 {
    seed[pc % 32] ^ (pc as u8).wrapping_mul(31)
}

pub fn decode_function(
    encoded: &EncodedFunction,
    map: &OpcodeMap,
    seed: &[u8; 32],
) -> Result<Vec<DecodedInst>, String> {
    let mut pc = 0usize;
    let mut out = Vec::new();
    while pc < encoded.code.len() {
        let wire_pc = pc;
        let op = map.decode_op(encoded.code[pc]);
        pc += 1;
        let inst = match op {
            Op::Trap => return Err(format!("invalid opcode at {wire_pc}")),
            Op::Nop => DecodedInst::Nop,
            Op::Halt => DecodedInst::Halt,
            Op::PushI64 => {
                let raw = read_u64(&encoded.code, &mut pc)?;
                DecodedInst::PushI64(xor_imm64(raw, seed, wire_pc) as i64)
            }
            Op::PushStr => {
                let raw = read_u16(&encoded.code, &mut pc)?;
                DecodedInst::PushStr(xor_imm64(u64::from(raw), seed, wire_pc) as u16)
            }
            Op::Pop => DecodedInst::Pop,
            Op::Dup => DecodedInst::Dup,
            Op::Swap => DecodedInst::Swap,
            Op::LoadArg => {
                DecodedInst::LoadArg(read_u8(&encoded.code, &mut pc)? ^ imm_byte(seed, wire_pc))
            }
            Op::LoadLocal => {
                DecodedInst::LoadLocal(read_u8(&encoded.code, &mut pc)? ^ imm_byte(seed, wire_pc))
            }
            Op::StoreLocal => {
                DecodedInst::StoreLocal(read_u8(&encoded.code, &mut pc)? ^ imm_byte(seed, wire_pc))
            }
            Op::Add => DecodedInst::Add,
            Op::Sub => DecodedInst::Sub,
            Op::Mul => DecodedInst::Mul,
            Op::Div => DecodedInst::Div,
            Op::Mod => DecodedInst::Mod,
            Op::Eq => DecodedInst::Eq,
            Op::Ne => DecodedInst::Ne,
            Op::Lt => DecodedInst::Lt,
            Op::Gt => DecodedInst::Gt,
            Op::Le => DecodedInst::Le,
            Op::Ge => DecodedInst::Ge,
            Op::Jmp => DecodedInst::Jmp(
                xor_imm64(read_u64(&encoded.code, &mut pc)?, seed, wire_pc) as usize,
            ),
            Op::Jz => {
                DecodedInst::Jz(xor_imm64(read_u64(&encoded.code, &mut pc)?, seed, wire_pc) as usize)
            }
            Op::Jnz => DecodedInst::Jnz(
                xor_imm64(read_u64(&encoded.code, &mut pc)?, seed, wire_pc) as usize,
            ),
            Op::Call => {
                let raw = read_u16(&encoded.code, &mut pc)?;
                DecodedInst::Call(xor_imm64(u64::from(raw), seed, wire_pc) as u16)
            }
            Op::Ret => DecodedInst::Ret,
            Op::Enter => {
                DecodedInst::Enter(read_u8(&encoded.code, &mut pc)? ^ imm_byte(seed, wire_pc))
            }
            Op::OpaqueEven => DecodedInst::OpaqueEven,
            Op::SetState => {
                DecodedInst::SetState(xor_imm64(read_u64(&encoded.code, &mut pc)?, seed, wire_pc))
            }
            Op::Dispatch => {
                let raw = read_u16(&encoded.code, &mut pc)?;
                DecodedInst::Dispatch(xor_imm64(u64::from(raw), seed, wire_pc) as u16)
            }
            Op::HostCheck => DecodedInst::HostCheck,
            Op::And => DecodedInst::And,
            Op::Or => DecodedInst::Or,
            Op::Xor => DecodedInst::Xor,
            Op::Shl => DecodedInst::Shl,
            Op::ShrS => DecodedInst::ShrS,
            Op::ShrU => DecodedInst::ShrU,
            Op::Not => DecodedInst::Not,
            Op::Load8 => DecodedInst::Load8,
            Op::Store8 => DecodedInst::Store8,
            Op::Load64 => DecodedInst::Load64,
            Op::Store64 => DecodedInst::Store64,
            Op::MemSize => DecodedInst::MemSize,
            Op::MemGrow => DecodedInst::MemGrow,
            Op::MemCopy => DecodedInst::MemCopy,
            Op::MemFill => DecodedInst::MemFill,
            Op::TruncI32 => DecodedInst::TruncI32,
            Op::Load32 => DecodedInst::Load32,
            Op::Store32 => DecodedInst::Store32,
        };
        out.push(inst);
        let _ = wire_pc;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
pub enum DecodedInst {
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
    And,
    Or,
    Xor,
    Shl,
    ShrS,
    ShrU,
    Not,
    Load8,
    Store8,
    Load64,
    Store64,
    MemSize,
    MemGrow,
    MemCopy,
    MemFill,
    TruncI32,
    Load32,
    Store32,
}

fn read_u8(code: &[u8], pc: &mut usize) -> Result<u8, String> {
    let v = *code.get(*pc).ok_or("truncated bytecode")?;
    *pc += 1;
    Ok(v)
}

fn read_u16(code: &[u8], pc: &mut usize) -> Result<u16, String> {
    if *pc + 2 > code.len() {
        return Err("truncated bytecode".into());
    }
    let v = u16::from_le_bytes(code[*pc..*pc + 2].try_into().unwrap());
    *pc += 2;
    Ok(v)
}

fn read_u64(code: &[u8], pc: &mut usize) -> Result<u64, String> {
    if *pc + 8 > code.len() {
        return Err("truncated bytecode".into());
    }
    let v = u64::from_le_bytes(code[*pc..*pc + 8].try_into().unwrap());
    *pc += 8;
    Ok(v)
}
