//! Canonical instruction set and per-build opcode permutation.

use crate::rand::rand_bytes;

/// Canonical opcodes. Encoded bytes are a per-build permutation of these IDs.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Nop = 1,
    Halt = 2,
    PushI64 = 3,
    PushConst = 4,
    PushStr = 5,
    Pop = 6,
    Dup = 7,
    Add = 8,
    Sub = 9,
    Mul = 10,
    Xor = 11,
    And = 12,
    Or = 13,
    Not = 14,
    Eq = 15,
    Ne = 16,
    Lt = 17,
    Le = 18,
    Gt = 19,
    Ge = 20,
    Jmp = 21,
    Jz = 22,
    Jnz = 23,
    Load = 24,
    Store = 25,
    Call = 26,
    Ret = 27,
    Sha256Eq = 28,
    Opaque = 29,
    CheckIntegrity = 30,
}

impl Op {
    pub fn from_canonical(id: u8) -> Option<Self> {
        Some(match id {
            1 => Op::Nop,
            2 => Op::Halt,
            3 => Op::PushI64,
            4 => Op::PushConst,
            5 => Op::PushStr,
            6 => Op::Pop,
            7 => Op::Dup,
            8 => Op::Add,
            9 => Op::Sub,
            10 => Op::Mul,
            11 => Op::Xor,
            12 => Op::And,
            13 => Op::Or,
            14 => Op::Not,
            15 => Op::Eq,
            16 => Op::Ne,
            17 => Op::Lt,
            18 => Op::Le,
            19 => Op::Gt,
            20 => Op::Ge,
            21 => Op::Jmp,
            22 => Op::Jz,
            23 => Op::Jnz,
            24 => Op::Load,
            25 => Op::Store,
            26 => Op::Call,
            27 => Op::Ret,
            28 => Op::Sha256Eq,
            29 => Op::Opaque,
            30 => Op::CheckIntegrity,
            _ => return None,
        })
    }

    pub fn operand_len(self) -> usize {
        match self {
            Op::PushI64 => 8,
            Op::PushConst | Op::PushStr | Op::Jmp | Op::Jz | Op::Jnz | Op::Call => 2,
            Op::Load | Op::Store => 1,
            _ => 0,
        }
    }
}

/// `encode[canonical] = wire byte`, `decode[wire] = canonical` (0 = invalid).
#[derive(Debug, Clone)]
pub struct OpcodeMap {
    pub encode: [u8; 256],
    pub decode: [u8; 256],
}

impl OpcodeMap {
    pub fn identity() -> Self {
        let mut encode = [0u8; 256];
        let mut decode = [0u8; 256];
        for i in 0..=255u8 {
            encode[i as usize] = i;
            decode[i as usize] = i;
        }
        Self { encode, decode }
    }

    pub fn random() -> Result<Self, String> {
        let mut wire: Vec<u8> = (0..=255u8).collect();
        // Fisher-Yates with rejection-free bytes from the OS CSPRNG.
        for i in (1..wire.len()).rev() {
            let mut buf = [0u8; 2];
            rand_bytes(&mut buf)?;
            let j = (u16::from_le_bytes(buf) as usize) % (i + 1);
            wire.swap(i, j);
        }
        let mut encode = [0u8; 256];
        let mut decode = [0u8; 256];
        for canonical in 0..=255u8 {
            let encoded = wire[canonical as usize];
            encode[canonical as usize] = encoded;
            decode[encoded as usize] = canonical;
        }
        Ok(Self { encode, decode })
    }

    pub fn encode_op(&self, op: Op) -> u8 {
        self.encode[op as u8 as usize]
    }

    pub fn decode_byte(&self, wire: u8) -> Option<Op> {
        Op::from_canonical(self.decode[wire as usize])
    }

    pub fn encode_table_bytes(&self) -> [u8; 256] {
        self.decode
    }

    pub fn from_decode_table(decode: [u8; 256]) -> Result<Self, String> {
        let mut seen = [false; 256];
        for &canonical in &decode {
            if seen[canonical as usize] {
                return Err("opcode decode table is not a permutation".into());
            }
            seen[canonical as usize] = true;
        }
        let mut encode = [0u8; 256];
        for (wire, &canonical) in decode.iter().enumerate() {
            encode[canonical as usize] = wire as u8;
        }
        Ok(Self { encode, decode })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_map_round_trips_every_opcode() {
        let map = OpcodeMap::random().expect("csprng");
        for id in 1..=30u8 {
            let op = Op::from_canonical(id).expect("op");
            let wire = map.encode_op(op);
            assert_eq!(map.decode_byte(wire), Some(op));
        }
        OpcodeMap::from_decode_table(map.decode).expect("permutation");
    }
}
