//! JSON Schemas generated from Rust types, and a small validator for hand-written schemas.

use schemars::JsonSchema;
use serde_json::{Map, Value, json};

/// The input schema of a tool without arguments.
#[must_use]
pub fn empty_object() -> Value {
    json!({ "type": "object", "additionalProperties": false })
}

/// The JSON Schema of `T` (draft 2020-12), as an object schema for tool inputs.
///
/// `()` and other non-object types become [`empty_object`].
#[must_use]
pub fn input_schema<T: JsonSchema>() -> Value {
    let mut schema = schemars::SchemaGenerator::default()
        .into_root_schema_for::<T>()
        .to_value();
    if let Value::Object(map) = &mut schema {
        map.remove("$schema");
        if map.get("type").and_then(Value::as_str) != Some("object") {
            return empty_object();
        }
    }
    schema
}

/// The JSON Schema of `T` for an output, or `None` when `T` isn't an object (MCP output schemas
/// must describe an object).
#[must_use]
pub fn output_schema<T: JsonSchema>() -> Option<Value> {
    let mut schema = schemars::SchemaGenerator::default()
        .into_root_schema_for::<T>()
        .to_value();
    let map = schema.as_object_mut()?;
    map.remove("$schema");
    (map.get("type").and_then(Value::as_str) == Some("object")).then_some(schema)
}

/// Whether `T`'s schema is the empty `()`/null schema, so the tool takes no arguments.
#[must_use]
pub fn is_unit<T: JsonSchema>() -> bool {
    let schema = schemars::SchemaGenerator::default()
        .into_root_schema_for::<T>()
        .to_value();
    schema.get("type").and_then(Value::as_str) == Some("null")
}

/// Check `value` against the common keywords of a hand-written schema: `type`, `required`,
/// `properties`, `additionalProperties: false`, `enum`, `items`, `minimum`, `maximum`,
/// `minLength`, `maxLength`, `maxItems`. Returns the first problem as `path: message`.
#[must_use]
pub fn validate(schema: &Value, value: &Value) -> Option<String> {
    check(schema, value, "")
}

fn check(schema: &Value, value: &Value, path: &str) -> Option<String> {
    let schema = schema.as_object()?;
    let at = |message: &str| {
        Some(if path.is_empty() {
            message.to_owned()
        } else {
            format!("{path}: {message}")
        })
    };
    if let Some(expected) = schema.get("type") {
        let types: Vec<&str> = match expected {
            Value::String(kind) => vec![kind.as_str()],
            Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !types.is_empty() && !types.iter().any(|kind| is_type(kind, value)) {
            return at(&format!("expected {}", types.join(" or ")));
        }
    }
    if let Some(Value::Array(allowed)) = schema.get("enum")
        && !allowed.contains(value)
    {
        return at("is not one of the allowed values");
    }
    match value {
        Value::Object(object) => check_object(schema, object, path),
        Value::Array(items) => {
            if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
                && items.len() as u64 > max
            {
                return at(&format!("at most {max} items"));
            }
            let item_schema = schema.get("items")?;
            items
                .iter()
                .enumerate()
                .find_map(|(index, item)| check(item_schema, item, &format!("{path}[{index}]")))
        }
        Value::String(text) => {
            let length = text.chars().count() as u64;
            if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
                && length < min
            {
                return at(&format!("at least {min} characters"));
            }
            if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
                && length > max
            {
                return at(&format!("at most {max} characters"));
            }
            None
        }
        Value::Number(number) => {
            let number = number.as_f64()?;
            if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
                && number < min
            {
                return at(&format!("must be at least {min}"));
            }
            if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
                && number > max
            {
                return at(&format!("must be at most {max}"));
            }
            None
        }
        _ => None,
    }
}

fn check_object(
    schema: &Map<String, Value>,
    object: &Map<String, Value>,
    path: &str,
) -> Option<String> {
    let join = |key: &str| {
        if path.is_empty() {
            key.to_owned()
        } else {
            format!("{path}.{key}")
        }
    };
    if let Some(Value::Array(required)) = schema.get("required") {
        for key in required.iter().filter_map(Value::as_str) {
            if !object.contains_key(key) {
                return Some(format!("{}: is required", join(key)));
            }
        }
    }
    let properties = schema.get("properties").and_then(Value::as_object);
    for (key, item) in object {
        match properties.and_then(|properties| properties.get(key)) {
            Some(property) => {
                if let Some(problem) = check(property, item, &join(key)) {
                    return Some(problem);
                }
            }
            None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                return Some(format!("{}: is not a known argument", join(key)));
            }
            None => {}
        }
    }
    None
}

fn is_type(kind: &str, value: &Value) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(schemars::JsonSchema, serde::Deserialize)]
    #[allow(dead_code)]
    struct Args {
        /// The title.
        title: String,
        count: Option<u32>,
    }

    #[test]
    fn generates_object_schemas() {
        let schema = input_schema::<Args>();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["properties"]["title"]["description"], "The title.");
        assert!(schema.get("$schema").is_none());
        assert_eq!(input_schema::<()>(), empty_object());
        assert!(is_unit::<()>());
        assert!(!is_unit::<Args>());
        assert!(output_schema::<Args>().is_some());
        assert!(output_schema::<Vec<u8>>().is_none());
    }

    #[test]
    fn validates_hand_written_schemas() {
        let schema = json!({
            "type": "object",
            "properties": {
                "name": { "type": "string", "minLength": 2, "maxLength": 5 },
                "age": { "type": "integer", "minimum": 0 },
                "tags": { "type": "array", "items": { "type": "string" }, "maxItems": 2 },
                "kind": { "enum": ["a", "b"] }
            },
            "required": ["name"],
            "additionalProperties": false
        });
        assert_eq!(validate(&schema, &json!({ "name": "ok" })), None);
        assert_eq!(validate(&schema, &json!({})).unwrap(), "name: is required");
        assert!(
            validate(&schema, &json!({ "name": "x" }))
                .unwrap()
                .contains("at least 2")
        );
        assert!(
            validate(&schema, &json!({ "name": "ok", "age": -1 }))
                .unwrap()
                .contains("at least 0")
        );
        assert!(
            validate(&schema, &json!({ "name": "ok", "age": 1.5 }))
                .unwrap()
                .contains("integer")
        );
        assert!(
            validate(&schema, &json!({ "name": "ok", "tags": [1] }))
                .unwrap()
                .starts_with("tags[0]")
        );
        assert!(validate(&schema, &json!({ "name": "ok", "tags": ["a","b","c"] })).is_some());
        assert!(validate(&schema, &json!({ "name": "ok", "kind": "c" })).is_some());
        assert!(
            validate(&schema, &json!({ "name": "ok", "extra": 1 }))
                .unwrap()
                .contains("not a known")
        );
        assert!(
            validate(&schema, &json!([]))
                .unwrap()
                .contains("expected object")
        );
    }
}
