//! Canonical opcodes and per-build randomized wire maps.

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};

pub const OP_COUNT: usize = 50;
pub const DEFAULT_SCRATCH_BYTES: usize = 65_536;
pub const MAX_SCRATCH_BYTES: usize = 16 * 1024 * 1024;
pub const WASM_PAGE_BYTES: usize = 65_536;
pub const MAX_CALL_DEPTH: usize = 256;
/// Shared interpreter step budget for unprotected eval and protected run.
pub const MAX_STEPS: usize = 1_000_000;

/// Jump targets may land on `code_len` (function exit) but never past it.
pub fn check_jump(target: usize, code_len: usize) -> Result<usize, String> {
    if target > code_len {
        Err(format!(
            "jump target {target} out of range (code length {code_len})"
        ))
    } else {
        Ok(target)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Trap = 0,
    Nop = 1,
    Halt = 2,
    PushI64 = 3,
    PushStr = 4,
    Pop = 5,
    Dup = 6,
    LoadArg = 7,
    LoadLocal = 8,
    StoreLocal = 9,
    Add = 10,
    Sub = 11,
    Mul = 12,
    Div = 13,
    Mod = 14,
    Eq = 15,
    Ne = 16,
    Lt = 17,
    Gt = 18,
    Le = 19,
    Ge = 20,
    Jmp = 21,
    Jz = 22,
    Jnz = 23,
    Call = 24,
    Ret = 25,
    Enter = 26,
    OpaqueEven = 27,
    SetState = 28,
    Dispatch = 29,
    HostCheck = 30,
    Swap = 31,
    And = 32,
    Or = 33,
    Xor = 34,
    Shl = 35,
    ShrS = 36,
    ShrU = 37,
    Not = 38,
    Load8 = 39,
    Store8 = 40,
    Load64 = 41,
    Store64 = 42,
    MemSize = 43,
    MemGrow = 44,
    MemCopy = 45,
    MemFill = 46,
    TruncI32 = 47,
    Load32 = 48,
    Store32 = 49,
}

impl Op {
    pub fn from_canonical(id: u8) -> Option<Self> {
        Some(match id {
            0 => Self::Trap,
            1 => Self::Nop,
            2 => Self::Halt,
            3 => Self::PushI64,
            4 => Self::PushStr,
            5 => Self::Pop,
            6 => Self::Dup,
            7 => Self::LoadArg,
            8 => Self::LoadLocal,
            9 => Self::StoreLocal,
            10 => Self::Add,
            11 => Self::Sub,
            12 => Self::Mul,
            13 => Self::Div,
            14 => Self::Mod,
            15 => Self::Eq,
            16 => Self::Ne,
            17 => Self::Lt,
            18 => Self::Gt,
            19 => Self::Le,
            20 => Self::Ge,
            21 => Self::Jmp,
            22 => Self::Jz,
            23 => Self::Jnz,
            24 => Self::Call,
            25 => Self::Ret,
            26 => Self::Enter,
            27 => Self::OpaqueEven,
            28 => Self::SetState,
            29 => Self::Dispatch,
            30 => Self::HostCheck,
            31 => Self::Swap,
            32 => Self::And,
            33 => Self::Or,
            34 => Self::Xor,
            35 => Self::Shl,
            36 => Self::ShrS,
            37 => Self::ShrU,
            38 => Self::Not,
            39 => Self::Load8,
            40 => Self::Store8,
            41 => Self::Load64,
            42 => Self::Store64,
            43 => Self::MemSize,
            44 => Self::MemGrow,
            45 => Self::MemCopy,
            46 => Self::MemFill,
            47 => Self::TruncI32,
            48 => Self::Load32,
            49 => Self::Store32,
            _ => return None,
        })
    }

    pub fn operand_bytes(self) -> usize {
        match self {
            Self::PushI64 | Self::Jmp | Self::Jz | Self::Jnz | Self::SetState => 8,
            Self::PushStr | Self::Call | Self::Dispatch => 2,
            Self::LoadArg | Self::LoadLocal | Self::StoreLocal | Self::Enter => 1,
            _ => 0,
        }
    }
}

/// Maps canonical opcode ids onto shuffled wire bytes. Unused wire bytes trap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcodeMap {
    pub encode: [u8; 256],
    pub decode: [u8; 256],
}

impl OpcodeMap {
    pub fn identity() -> Self {
        let mut encode = [0u8; 256];
        let mut decode = [0u8; 256];
        for i in 0..OP_COUNT {
            encode[i] = i as u8;
            decode[i] = i as u8;
        }
        Self { encode, decode }
    }

    pub fn random() -> Self {
        let mut wires: Vec<u8> = (1u8..=254).collect();
        // Fisher-Yates using the system CSPRNG.
        let mut rng = UnwrapErr(SysRng);
        for i in (1..wires.len()).rev() {
            let j = (rng.next_u32() as usize) % (i + 1);
            wires.swap(i, j);
        }
        let mut encode = [0u8; 256];
        let mut decode = [0u8; 256];
        for canon in 1..OP_COUNT {
            let wire = wires[canon - 1];
            encode[canon] = wire;
            decode[wire as usize] = canon as u8;
        }
        Self { encode, decode }
    }

    pub fn encode_op(&self, op: Op) -> u8 {
        self.encode[op as usize]
    }

    pub fn decode_op(&self, wire: u8) -> Op {
        Op::from_canonical(self.decode[wire as usize]).unwrap_or(Op::Trap)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.encode);
        out.extend_from_slice(&self.decode);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 512 {
            return Err("opcode map must be 512 bytes".into());
        }
        let mut encode = [0u8; 256];
        let mut decode = [0u8; 256];
        encode.copy_from_slice(&bytes[..256]);
        decode.copy_from_slice(&bytes[256..]);
        let map = Self { encode, decode };
        map.validate()?;
        Ok(map)
    }

    /// Require a consistent encoding of the canonical opcode set.
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = [false; 256];
        for canon in 0..OP_COUNT {
            let wire = self.encode[canon];
            if canon == 0 {
                if wire != 0 {
                    return Err("opcode map trap encoding must stay 0".into());
                }
                continue;
            }
            if wire == 0 {
                return Err(format!("opcode map canonical {canon} encodes to trap"));
            }
            if seen[wire as usize] {
                return Err("opcode map is not bijective: duplicate wire byte".into());
            }
            seen[wire as usize] = true;
            if self.decode[wire as usize] != canon as u8 {
                return Err("opcode map encode/decode tables are not inverses".into());
            }
        }
        Ok(())
    }
}

/// Rolling XOR mask for immediates so raw integers are not stored in the clear
/// after opcode encoding. The mask is derived from the per-build seed.
pub fn imm_mask(seed: &[u8; 32], pc: usize) -> u64 {
    let mut x = u64::from_le_bytes(seed[0..8].try_into().unwrap_or([0; 8]));
    x ^= (pc as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= u64::from_le_bytes(seed[8..16].try_into().unwrap_or([0; 8])).rotate_left(17);
    x
}

pub fn xor_imm64(value: u64, seed: &[u8; 32], pc: usize) -> u64 {
    value ^ imm_mask(seed, pc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_random_maps_round_trip() {
        OpcodeMap::identity().validate().unwrap();
        let random = OpcodeMap::random();
        random.validate().unwrap();
        let decoded = OpcodeMap::from_bytes(&random.to_bytes()).unwrap();
        assert_eq!(decoded, random);
    }

    #[test]
    fn from_bytes_rejects_non_bijective_maps() {
        let mut bytes = OpcodeMap::identity().to_bytes();
        bytes[1] = 1;
        bytes[2] = 1;
        let err = OpcodeMap::from_bytes(&bytes).unwrap_err();
        assert!(
            err.contains("bijective") || err.contains("inverses") || err.contains("trap"),
            "{err}"
        );
        let err = OpcodeMap::from_bytes(&[0u8; 16]).unwrap_err();
        assert!(err.contains("512"), "{err}");
    }

    #[test]
    fn check_jump_allows_function_exit_and_rejects_past_end() {
        assert_eq!(check_jump(4, 4).unwrap(), 4);
        assert!(check_jump(5, 4).unwrap_err().contains("out of range"));
    }

    #[test]
    fn opcode_map_property_random_maps_are_bijective() {
        for _ in 0..32 {
            let map = OpcodeMap::random();
            map.validate().unwrap();
            for canon in 1..OP_COUNT {
                let wire = map.encode[canon];
                assert_ne!(wire, 0);
                assert_eq!(map.decode[wire as usize], canon as u8);
            }
        }
    }
}
