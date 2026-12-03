use crate::MobileError;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};
use std::fmt;

/// serde_json::Value normally accepts the last duplicate member. At a protocol boundary that
/// would make native and Rust interpretations disagree, so reject duplicates recursively.
struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("finite JSON without duplicate fields") }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(v))) }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> { Ok(StrictValue(Value::Number(v.into()))) }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> { Ok(StrictValue(Value::Number(v.into()))) }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Number::from_f64(v).map(|n| StrictValue(Value::Number(n))).ok_or_else(|| E::custom("non-finite number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(v.into()))) }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(v))) }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictValue(value)) = seq.next_element()? { values.push(value); }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some((key, StrictValue(value))) = map.next_entry::<String, StrictValue>()? {
                    if values.contains_key(&key) { return Err(de::Error::custom(format!("duplicate JSON member: {key}"))); }
                    values.insert(key, value);
                }
                Ok(StrictValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}
pub(crate) fn parse(raw: &str) -> Result<Value, MobileError> {
    if raw.len() > 2 * 1024 * 1024 { return Err(MobileError::protocol("JSON body exceeds 2 MiB")); }
    serde_json::from_str::<StrictValue>(raw).map(|v| v.0).map_err(|e| MobileError::protocol(format!("invalid JSON: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicate_members_at_every_depth_and_nonfinite_values() {
        for raw in [r#"{"a":1,"a":2}"#, r#"{"a":[{"x":1,"x":2}]}"#, r#"{"a":NaN}"#, r#"{"a":1e999}"#] {
            assert!(parse(raw).is_err(), "accepted {raw}");
        }
        assert!(parse(r#"{"a":[1,true,null,{"x":2}]}"#).is_ok());
    }
}
