//! Canonical ASCII JSON encoding and strict duplicate-key/depth JSON parsing.

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt::{self, Write as _};

const MAX_DEPTH: usize = 128;

/// Serialize a JSON value deterministically: sorted object keys, compact separators,
/// ASCII-only escaping (matching Python's `json.dumps(..., sort_keys=True,
/// separators=(',', ':'), ensure_ascii=True, allow_nan=False)`).
pub fn canonical(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    write_canonical(value, &mut out, 0)?;
    Ok(out.into_bytes())
}

pub fn canonical_string(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(value, &mut out, 0)?;
    Ok(out)
}

/// Serialize a JSON value with compact separators and ASCII escaping, preserving map order.
pub fn compact_ascii(value: &Value) -> Result<Vec<u8>, String> {
    // serde_json::Map without preserve_order is a BTreeMap, so keys are already sorted.
    canonical(value)
}

fn write_canonical(value: &Value, out: &mut String, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("JSON recursion limit exceeded".into());
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err("Nonfinite JSON number".into());
                }
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => write_ascii_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_ascii_string(k, out);
                out.push(':');
                write_canonical(&map[*k], out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Pretty-print JSON with 2-space indent and ASCII escaping (matching Python's
/// `json.dumps(val, indent=2, ensure_ascii=True)`).
pub fn pretty_ascii(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_pretty(value, &mut out, 0)?;
    Ok(out)
}

fn write_pretty(value: &Value, out: &mut String, indent: usize) -> Result<(), String> {
    if indent / 2 > MAX_DEPTH {
        return Err("JSON recursion limit exceeded".into());
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err("Nonfinite JSON number".into());
                }
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => write_ascii_string(s, out),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push_str("[\n");
            let child = indent + 2;
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                for _ in 0..child {
                    out.push(' ');
                }
                write_pretty(item, out, child)?;
            }
            out.push('\n');
            for _ in 0..indent {
                out.push(' ');
            }
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            out.push_str("{\n");
            let child = indent + 2;
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                for _ in 0..child {
                    out.push(' ');
                }
                write_ascii_string(k, out);
                out.push_str(": ");
                write_pretty(&map[*k], out, child)?;
            }
            out.push('\n');
            for _ in 0..indent {
                out.push(' ');
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_ascii_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x7f => out.push(c),
            c if (c as u32) <= 0xffff => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
        }
    }
    out.push('"');
}

/// Strictly parse UTF-8 JSON: rejects duplicate keys at any depth, nonfinite numbers,
/// trailing data, invalid UTF-8, and excessive nesting.
pub fn parse_strict_json(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Invalid UTF-8".to_string())?;
    let mut de = serde_json::Deserializer::from_str(text);
    let seed = StrictSeed { depth: 0 };
    let value = seed
        .deserialize(&mut de)
        .map_err(|e| format!("Invalid JSON: {e}"))?;
    de.end().map_err(|e| format!("Trailing JSON data: {e}"))?;
    Ok(value)
}

struct StrictSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_DEPTH {
            return Err(de::Error::custom("JSON depth limit exceeded"));
        }
        deserializer.deserialize_any(StrictVisitor { depth: self.depth })
    }
}

struct StrictVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any valid strict JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        if !v.is_finite() {
            return Err(de::Error::custom("Nonfinite number"));
        }
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("Nonfinite number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictSeed {
            depth: self.depth + 1,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom("Duplicate key"));
            }
            let val = map.next_value_seed(StrictSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

/// Check that a JSON value is an exact integer (not a float or bool).
pub fn as_exact_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => {
            if n.is_i64() {
                n.as_i64()
            } else if n.is_u64() {
                n.as_u64().and_then(|u| i64::try_from(u).ok())
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_matches_python_ascii_escaping() {
        let val = json!({"b": "\x7f\u{0080}\u{1f600}", "a": 1});
        let encoded = String::from_utf8(canonical(&val).unwrap()).unwrap();
        assert_eq!(encoded, r#"{"a":1,"b":"\u007f\u0080\ud83d\ude00"}"#);
    }

    #[test]
    fn strict_json_rejects_duplicates_and_nonfinite() {
        assert!(parse_strict_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json(br#"{"x":{"a":1,"a":2}}"#).is_err());
        assert!(parse_strict_json(br#"{"a":NaN}"#).is_err());
        assert!(parse_strict_json(br#"{"a":Infinity}"#).is_err());
        assert!(parse_strict_json(br#"{"a":1e309}"#).is_err());
        assert!(parse_strict_json(br#"{"a":1} trailing"#).is_err());
        assert!(parse_strict_json(br#"{"a":1,"b":[2,true,null]}"#).is_ok());
    }
}
