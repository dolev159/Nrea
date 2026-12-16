//! Strict JSON parsing helpers that reject duplicate object keys.
//!
//! `serde_json::Value` and derived structs normally accept duplicate keys with
//! last-wins semantics. NREA policy/config/JSON inputs fail closed instead:
//! duplicate keys at any nesting level are reported as an error.

use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

/// Wrapper that deserializes any JSON value while rejecting duplicate object keys.
#[derive(Debug, Clone)]
pub struct UniqueValue(pub Value);

/// Parse JSON text, rejecting duplicate object keys and trailing input.
pub fn parse_unique_json(text: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(text);
    let value = UniqueValue::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(value.0)
}

/// Parse bytes as strict UTF-8 JSON, rejecting duplicate object keys and
/// trailing input, then deserialize the resulting value.
pub fn parse_unique_json_bytes<T>(bytes: &[u8]) -> Result<T, String>
where
    T: DeserializeOwned,
{
    let text = std::str::from_utf8(bytes).map_err(|_| "input is not valid UTF-8".to_string())?;
    let value = parse_unique_json(text)?;
    serde_json::from_value(value).map_err(|e| e.to_string())
}

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(Number::from(value))))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(|n| UniqueValue(Value::Number(n)))
            .ok_or_else(|| E::custom("invalid JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value.to_string())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        UniqueValue::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element::<UniqueValue>()? {
            values.push(value.0);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            let value: UniqueValue = map.next_value()?;
            object.insert(key, value.0);
        }
        Ok(UniqueValue(Value::Object(object)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_json_without_duplicates() {
        let value = parse_unique_json(r#"{"a":1,"b":[true,null,"x",{"c":2.5}],"d":{}}"#).unwrap();
        assert_eq!(value["a"], 1);
        assert_eq!(value["b"][3]["c"], 2.5);
    }

    #[test]
    fn rejects_duplicate_keys_at_any_depth() {
        for text in [
            r#"{"a":1,"a":2}"#,
            r#"{"section":{"x":1,"x":2}}"#,
            r#"[{"nested":{"k":1,"k":2}}]"#,
        ] {
            let err = parse_unique_json(text).unwrap_err();
            assert!(err.contains("duplicate JSON object key"), "{err}");
        }
    }

    #[test]
    fn rejects_trailing_input() {
        assert!(parse_unique_json(r#"{"a":1} extra"#).is_err());
    }

    #[test]
    fn parse_unique_json_bytes_rejects_invalid_utf8_and_duplicate_keys() {
        let value: Value = parse_unique_json_bytes(br#"{"a":1}"#).unwrap();
        assert_eq!(value["a"], 1);
        let err: String = parse_unique_json_bytes::<Value>(b"{\"a\":\xff}")
            .map(|v| v.to_string())
            .unwrap_err();
        assert_eq!(err, "input is not valid UTF-8");
        let err: String = parse_unique_json_bytes::<Value>(br#"{"a":1,"a":2}"#)
            .map(|v| v.to_string())
            .unwrap_err();
        assert!(err.contains("duplicate JSON object key"), "{err}");
    }
}
