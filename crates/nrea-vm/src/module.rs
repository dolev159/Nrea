//! Encrypted, signed virtualized module format (`*.nreavm`).

use crate::compiler::CompiledProgram;
use crate::opcode::{Op, OpcodeMap};
use crate::rand::{rand_array, rand_bytes};
use crate::value::Value;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nrea_assets::{decrypt_envelope, encrypt_bytes, EncryptedAssetEnvelope};
use nrea_core::fsutil::sha256_bytes;
use sha2::{Digest, Sha256};

pub const MODULE_MAGIC: &[u8; 8] = b"NREAVM1\0";
pub const MODULE_VERSION: u16 = 1;
const AAD_DOMAIN: &[u8] = b"nrea-vm/v1/payload";
const MAX_MODULE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VmModule {
    pub build_id: [u8; 16],
    pub decode_table: [u8; 256],
    pub constants: Vec<Value>,
    pub strings: Vec<String>,
    pub code: Vec<u8>,
    pub entries: Vec<(String, u16, u8)>,
    pub payload_sha256: String,
    pub runtime_sha256: Option<String>,
    pub public_key: Option<[u8; 32]>,
    pub signature: Option<[u8; 64]>,
}

#[derive(Debug, Clone)]
pub struct ModuleBytes {
    pub bytes: Vec<u8>,
    pub build_id_hex: String,
    pub payload_sha256: String,
}

fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_u16(data: &[u8], i: &mut usize) -> Result<u16, String> {
    if *i + 2 > data.len() {
        return Err("truncated module (u16)".into());
    }
    let v = u16::from_le_bytes([data[*i], data[*i + 1]]);
    *i += 2;
    Ok(v)
}

fn read_u32(data: &[u8], i: &mut usize) -> Result<u32, String> {
    if *i + 4 > data.len() {
        return Err("truncated module (u32)".into());
    }
    let v = u32::from_le_bytes(
        data[*i..*i + 4]
            .try_into()
            .map_err(|_| "truncated module (u32)".to_string())?,
    );
    *i += 4;
    Ok(v)
}

fn encode_program(program: &CompiledProgram, map: &OpcodeMap) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(&map.encode_table_bytes());
    write_u16(
        &mut out,
        u16::try_from(program.constants.len()).map_err(|_| "too many constants")?,
    );
    for c in &program.constants {
        match c {
            Value::Int(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Value::Bool(b) => {
                out.push(2);
                out.push(u8::from(*b));
            }
            Value::Str(s) => {
                out.push(3);
                let bytes = s.as_bytes();
                write_u16(
                    &mut out,
                    u16::try_from(bytes.len()).map_err(|_| "constant string too long")?,
                );
                out.extend_from_slice(bytes);
            }
        }
    }
    write_u16(
        &mut out,
        u16::try_from(program.strings.len()).map_err(|_| "too many strings")?,
    );
    for s in &program.strings {
        let bytes = s.as_bytes();
        write_u16(
            &mut out,
            u16::try_from(bytes.len()).map_err(|_| "string too long")?,
        );
        out.extend_from_slice(bytes);
    }
    // Remap opcodes in the instruction stream.
    let remapped = remap_code(&program.code, map)?;
    write_u32(
        &mut out,
        u32::try_from(remapped.len()).map_err(|_| "code too large")?,
    );
    out.extend_from_slice(&remapped);
    write_u16(
        &mut out,
        u16::try_from(program.entries.len()).map_err(|_| "too many entries")?,
    );
    for (name, entry) in &program.entries {
        let nb = name.as_bytes();
        if nb.len() > 255 {
            return Err("entry name too long".into());
        }
        out.push(nb.len() as u8);
        out.extend_from_slice(nb);
        write_u16(&mut out, entry.offset);
        out.push(entry.arity);
    }
    Ok(out)
}

fn remap_code(code: &[u8], map: &OpcodeMap) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(code.len());
    let mut i = 0;
    while i < code.len() {
        let canonical = code[i];
        let op = Op::from_canonical(canonical)
            .ok_or_else(|| format!("invalid canonical opcode {canonical} at {i}"))?;
        out.push(map.encode_op(op));
        i += 1;
        let n = op.operand_len();
        if i + n > code.len() {
            return Err("truncated operand in canonical code".into());
        }
        out.extend_from_slice(&code[i..i + n]);
        i += n;
    }
    Ok(out)
}

type DecodedProgram = (
    OpcodeMap,
    Vec<Value>,
    Vec<String>,
    Vec<u8>,
    Vec<(String, u16, u8)>,
);

fn decode_program(plain: &[u8]) -> Result<DecodedProgram, String> {
    if plain.len() < 256 + 2 {
        return Err("decrypted payload too small".into());
    }
    let mut decode = [0u8; 256];
    decode.copy_from_slice(&plain[..256]);
    let map = OpcodeMap::from_decode_table(decode)?;
    let mut i = 256;
    let const_count = read_u16(plain, &mut i)? as usize;
    let mut constants = Vec::new();
    for _ in 0..const_count {
        if i >= plain.len() {
            return Err("truncated constant pool".into());
        }
        let tag = plain[i];
        i += 1;
        match tag {
            1 => {
                if i + 8 > plain.len() {
                    return Err("truncated int constant".into());
                }
                let n = i64::from_le_bytes(plain[i..i + 8].try_into().map_err(|_| "int")?);
                i += 8;
                constants.push(Value::Int(n));
            }
            2 => {
                if i >= plain.len() {
                    return Err("truncated bool constant".into());
                }
                constants.push(Value::Bool(plain[i] != 0));
                i += 1;
            }
            3 => {
                let len = read_u16(plain, &mut i)? as usize;
                if i + len > plain.len() {
                    return Err("truncated string constant".into());
                }
                let s = std::str::from_utf8(&plain[i..i + len])
                    .map_err(|_| "constant string is not UTF-8")?
                    .to_string();
                i += len;
                constants.push(Value::Str(s));
            }
            other => return Err(format!("unknown constant tag {other}")),
        }
    }
    let str_count = read_u16(plain, &mut i)? as usize;
    let mut strings = Vec::new();
    for _ in 0..str_count {
        let len = read_u16(plain, &mut i)? as usize;
        if i + len > plain.len() {
            return Err("truncated string pool".into());
        }
        let s = std::str::from_utf8(&plain[i..i + len])
            .map_err(|_| "string pool entry is not UTF-8")?
            .to_string();
        i += len;
        strings.push(s);
    }
    let code_len = read_u32(plain, &mut i)? as usize;
    if i + code_len > plain.len() {
        return Err("truncated bytecode".into());
    }
    let code = plain[i..i + code_len].to_vec();
    i += code_len;
    let entry_count = read_u16(plain, &mut i)? as usize;
    let mut entries = Vec::new();
    for _ in 0..entry_count {
        if i >= plain.len() {
            return Err("truncated entry table".into());
        }
        let nlen = plain[i] as usize;
        i += 1;
        if i + nlen + 3 > plain.len() {
            return Err("truncated entry record".into());
        }
        let name = std::str::from_utf8(&plain[i..i + nlen])
            .map_err(|_| "entry name is not UTF-8")?
            .to_string();
        i += nlen;
        let offset = read_u16(plain, &mut i)?;
        if i >= plain.len() {
            return Err("truncated entry arity".into());
        }
        let arity = plain[i];
        i += 1;
        entries.push((name, offset, arity));
    }
    Ok((map, constants, strings, code, entries))
}

fn aad_for(build_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = AAD_DOMAIN.to_vec();
    aad.extend_from_slice(build_id);
    aad
}

fn mask_key(key: &[u8; 32], mask: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = key[i] ^ mask[i];
    }
    out
}

/// Compile a program into a signed, encrypted module.
pub fn seal_program(
    program: &CompiledProgram,
    signing_key: Option<&SigningKey>,
    runtime_sha256: Option<&str>,
) -> Result<ModuleBytes, String> {
    let map = OpcodeMap::random()?;
    let build_id = rand_array::<16>()?;
    let key = rand_array::<32>()?;
    let mask = rand_array::<32>()?;
    let masked = mask_key(&key, &mask);
    let plain = encode_program(program, &map)?;
    let envelope = encrypt_bytes(&plain, &key, &aad_for(&build_id))?;
    let nonce = hex::decode(&envelope.nonce).map_err(|_| "nonce hex")?;
    let ciphertext = hex::decode(&envelope.ciphertext).map_err(|_| "ciphertext hex")?;
    if nonce.len() != 12 {
        return Err("unexpected nonce length".into());
    }

    let mut body = Vec::new();
    body.extend_from_slice(MODULE_MAGIC);
    write_u16(&mut body, MODULE_VERSION);
    body.extend_from_slice(&build_id);
    body.extend_from_slice(&mask);
    body.extend_from_slice(&masked);
    body.extend_from_slice(&nonce);
    write_u32(
        &mut body,
        u32::try_from(ciphertext.len()).map_err(|_| "ciphertext too large")?,
    );
    body.extend_from_slice(&ciphertext);
    match runtime_sha256 {
        Some(h) if h.len() == 64 => {
            body.push(1);
            body.extend_from_slice(h.as_bytes());
        }
        Some(_) => return Err("runtime sha256 must be 64 hex characters".into()),
        None => body.push(0),
    }

    let checksum = Sha256::digest(&body);
    body.extend_from_slice(&checksum);

    if let Some(sk) = signing_key {
        let sig = sk.sign(&checksum);
        body.push(1);
        body.extend_from_slice(sk.verifying_key().as_bytes());
        body.extend_from_slice(&sig.to_bytes());
    } else {
        body.push(0);
    }

    Ok(ModuleBytes {
        payload_sha256: sha256_bytes(&plain),
        build_id_hex: hex::encode(build_id),
        bytes: body,
    })
}

fn verify_checksum(bytes: &[u8]) -> Result<(usize, [u8; 32]), String> {
    // Layout: body | checksum(32) | sigflag | optional sig
    if bytes.len() < 8 + 2 + 16 + 32 + 32 + 12 + 4 + 1 + 32 + 1 {
        return Err("module too small".into());
    }
    if &bytes[..8] != MODULE_MAGIC {
        return Err("not an NREA VM module (bad magic)".into());
    }
    // Find checksum: signature is optional at the end.
    let sigflag_unsigned = bytes[bytes.len() - 1];
    let (checksum_end, checksum_start) = if sigflag_unsigned == 0 {
        (bytes.len() - 1, bytes.len() - 1 - 32)
    } else if sigflag_unsigned == 1 {
        if bytes.len() < 1 + 64 + 32 + 1 + 32 {
            return Err("truncated signed module".into());
        }
        // last byte is sigflag=1, before that signature 64, pubkey 32?
        // We wrote: checksum, then sigflag, pubkey, signature.
        // So the last byte is NOT the flag. Recalculate from the start instead.
        return verify_checksum_from_start(bytes);
    } else {
        return verify_checksum_from_start(bytes);
    };
    let _ = (checksum_end, checksum_start);
    verify_checksum_from_start(bytes)
}

fn parse_header(bytes: &[u8]) -> Result<ParsedHeader, String> {
    if bytes.len() > MAX_MODULE_BYTES {
        return Err("module exceeds size limit".into());
    }
    if bytes.len() < 8 + 2 + 16 + 32 + 32 + 12 + 4 + 1 + 32 + 1 {
        return Err("module too small".into());
    }
    if &bytes[..8] != MODULE_MAGIC {
        return Err("not an NREA VM module (bad magic)".into());
    }
    let mut i = 8;
    let version = read_u16(bytes, &mut i)?;
    if version != MODULE_VERSION {
        return Err(format!("unsupported module version {version}"));
    }
    let mut build_id = [0u8; 16];
    build_id.copy_from_slice(&bytes[i..i + 16]);
    i += 16;
    let mut mask = [0u8; 32];
    mask.copy_from_slice(&bytes[i..i + 32]);
    i += 32;
    let mut masked = [0u8; 32];
    masked.copy_from_slice(&bytes[i..i + 32]);
    i += 32;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[i..i + 12]);
    i += 12;
    let ct_len = read_u32(bytes, &mut i)? as usize;
    if i + ct_len + 1 > bytes.len() {
        return Err("truncated ciphertext".into());
    }
    let ciphertext = bytes[i..i + ct_len].to_vec();
    i += ct_len;
    let runtime_flag = bytes[i];
    i += 1;
    let runtime_sha256 = if runtime_flag == 1 {
        if i + 64 > bytes.len() {
            return Err("truncated runtime hash".into());
        }
        let h = std::str::from_utf8(&bytes[i..i + 64])
            .map_err(|_| "runtime hash is not UTF-8")?
            .to_string();
        i += 64;
        Some(h)
    } else if runtime_flag == 0 {
        None
    } else {
        return Err("invalid runtime hash flag".into());
    };
    if i + 32 > bytes.len() {
        return Err("truncated checksum".into());
    }
    let mut checksum = [0u8; 32];
    checksum.copy_from_slice(&bytes[i..i + 32]);
    let body = &bytes[..i];
    let actual = Sha256::digest(body);
    if actual.as_slice() != checksum {
        return Err("module self-checksum mismatch (tamper detected)".into());
    }
    i += 32;
    if i >= bytes.len() {
        return Err("truncated signature flag".into());
    }
    let sigflag = bytes[i];
    i += 1;
    let (public_key, signature) = if sigflag == 1 {
        if i + 32 + 64 != bytes.len() {
            return Err("truncated or trailing signature bytes".into());
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&bytes[i..i + 32]);
        i += 32;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[i..i + 64]);
        (Some(pk), Some(sig))
    } else if sigflag == 0 {
        if i != bytes.len() {
            return Err("trailing bytes after unsigned module".into());
        }
        (None, None)
    } else {
        return Err("invalid signature flag".into());
    };
    Ok(ParsedHeader {
        build_id,
        mask,
        masked,
        nonce,
        ciphertext,
        runtime_sha256,
        checksum,
        public_key,
        signature,
    })
}

struct ParsedHeader {
    build_id: [u8; 16],
    mask: [u8; 32],
    masked: [u8; 32],
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    runtime_sha256: Option<String>,
    checksum: [u8; 32],
    public_key: Option<[u8; 32]>,
    signature: Option<[u8; 64]>,
}

fn verify_checksum_from_start(bytes: &[u8]) -> Result<(usize, [u8; 32]), String> {
    let parsed = parse_header(bytes)?;
    Ok((0, parsed.checksum))
}

/// Load, checksum, optionally verify Ed25519, decrypt, and parse a module.
pub fn open_module(
    bytes: &[u8],
    trusted_public_key: Option<&[u8; 32]>,
    require_signature: bool,
) -> Result<VmModule, String> {
    let parsed = parse_header(bytes)?;
    if require_signature && parsed.signature.is_none() {
        return Err("module is unsigned and a signature is required".into());
    }
    if let (Some(pk), Some(sig)) = (parsed.public_key, parsed.signature) {
        let verifying =
            VerifyingKey::from_bytes(&pk).map_err(|e| format!("invalid module public key: {e}"))?;
        let signature = Signature::from_bytes(&sig);
        verifying
            .verify(&parsed.checksum, &signature)
            .map_err(|_| "module Ed25519 signature verification failed".to_string())?;
        if let Some(trusted) = trusted_public_key {
            if trusted != &pk {
                return Err("module public key does not match the trusted key".into());
            }
        }
    } else if trusted_public_key.is_some() {
        return Err("trusted public key supplied but module is unsigned".into());
    }

    if let Some(expected) = &parsed.runtime_sha256 {
        crate::guards::verify_runtime_image(expected)?;
    }

    let key = mask_key(&parsed.masked, &parsed.mask);
    let envelope = EncryptedAssetEnvelope {
        magic: nrea_assets::ASSET_ENCRYPTION_MAGIC.into(),
        schema_version: nrea_assets::ASSET_ENCRYPTION_SCHEMA_VERSION.into(),
        algorithm: nrea_assets::ASSET_ENCRYPTION_ALGORITHM.into(),
        nonce: hex::encode(parsed.nonce),
        aad_sha256: sha256_bytes(&aad_for(&parsed.build_id)),
        ciphertext: hex::encode(&parsed.ciphertext),
    };
    let plain = decrypt_envelope(&envelope, &key, &aad_for(&parsed.build_id))?;
    let payload_sha256 = sha256_bytes(&plain);
    let (map, constants, strings, code, entries) = decode_program(&plain)?;
    Ok(VmModule {
        build_id: parsed.build_id,
        decode_table: map.decode,
        constants,
        strings,
        code,
        entries,
        payload_sha256,
        runtime_sha256: parsed.runtime_sha256,
        public_key: parsed.public_key,
        signature: parsed.signature,
    })
}

pub fn module_contains_plaintext(bytes: &[u8], needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Flip one byte in the ciphertext region for tamper tests. Fails if the
/// module cannot be parsed far enough to locate the ciphertext.
pub fn tamper_ciphertext_byte(bytes: &mut [u8]) -> Result<usize, String> {
    let parsed = parse_header(bytes)?;
    // Ciphertext starts after magic+ver+build+mask+masked+nonce+len
    let ct_at = 8 + 2 + 16 + 32 + 32 + 12 + 4;
    if ct_at >= bytes.len() || parsed.ciphertext.is_empty() {
        return Err("no ciphertext to tamper".into());
    }
    bytes[ct_at] ^= 0x01;
    Ok(ct_at)
}

// Silence unused helper during development of checksum path.
#[allow(dead_code)]
fn _keep_rand(buf: &mut [u8]) -> Result<(), String> {
    rand_bytes(buf)
}

#[allow(dead_code)]
fn _keep_verify(bytes: &[u8]) -> Result<(usize, [u8; 32]), String> {
    verify_checksum(bytes)
}
