//! Runtime values for the hybrid stack/register VM.

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i64),
    Bool(bool),
    Str(String),
}

impl Value {
    pub fn truthy(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Int(n) => *n != 0,
            Value::Str(s) => !s.is_empty(),
        }
    }

    pub fn as_i64(&self) -> Result<i64, String> {
        match self {
            Value::Int(n) => Ok(*n),
            Value::Bool(true) => Ok(1),
            Value::Bool(false) => Ok(0),
            Value::Str(_) => Err("expected integer, found string".into()),
        }
    }

    pub fn as_str(&self) -> Result<&str, String> {
        match self {
            Value::Str(s) => Ok(s),
            _ => Err("expected string".into()),
        }
    }

    pub fn sha256_hex(&self) -> String {
        let mut hasher = Sha256::new();
        match self {
            Value::Str(s) => hasher.update(s.as_bytes()),
            Value::Int(n) => hasher.update(n.to_le_bytes()),
            Value::Bool(b) => hasher.update([u8::from(*b)]),
        }
        hex::encode(hasher.finalize())
    }
}

pub fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Int(x), Value::Bool(y)) | (Value::Bool(y), Value::Int(x)) => {
            (*x != 0) == *y
        }
        _ => false,
    }
}
