//! Masks secrets and trims payloads before they reach the audit log.
//!
//! A port of the PHP `ArgumentRedactor`: values under secret-looking keys become `[redacted]`,
//! strings are clipped at 500 characters, lists at 10 items, nesting at depth 6, and base64
//! payloads of images, audio and embedded blobs are dropped.

use serde_json::{Map, Value};

/// Keys whose values are masked, matched as lowercase substrings of the key.
pub const DEFAULT_KEYS: &[&str] = &[
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "authorization",
    "auth_code",
    "code_verifier",
    "client_secret",
    "otp",
    "cvv",
    "card_number",
    "iban",
    "account_number",
    "signature",
    "access_key",
    "pairing",
    "webhook_url",
    "bearer",
    "cookie",
    "session",
];

const MAX_STRING: usize = 500;
const MAX_ITEMS: usize = 10;
const MAX_DEPTH: usize = 6;

/// The redaction rules.
#[derive(Debug, Clone)]
pub struct Redactor {
    keys: Vec<String>,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new(DEFAULT_KEYS.iter().map(|key| (*key).to_owned()).collect())
    }
}

impl Redactor {
    /// A redactor masking these keys.
    #[must_use]
    pub fn new(keys: Vec<String>) -> Self {
        Self {
            keys: keys
                .into_iter()
                .map(|key| key.to_ascii_lowercase())
                .collect(),
        }
    }

    /// Whether a key's value is masked.
    #[must_use]
    pub fn is_secret(&self, key: &str) -> bool {
        let key = key.to_ascii_lowercase();
        self.keys.iter().any(|secret| key.contains(secret.as_str()))
    }

    /// The redacted copy of arguments or a structured result.
    #[must_use]
    pub fn value(&self, value: &Value) -> Value {
        self.walk(value, 0)
    }

    fn walk(&self, value: &Value, depth: usize) -> Value {
        if depth >= MAX_DEPTH {
            return Value::String("[too deep]".into());
        }
        match value {
            Value::Object(object) => {
                let mut out = Map::new();
                for (key, item) in object {
                    if self.is_secret(key) && !item.is_null() {
                        out.insert(key.clone(), Value::String("[redacted]".into()));
                    } else {
                        out.insert(key.clone(), self.walk(item, depth + 1));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                let mut out: Vec<Value> = items
                    .iter()
                    .take(MAX_ITEMS)
                    .map(|item| self.walk(item, depth + 1))
                    .collect();
                if items.len() > MAX_ITEMS {
                    out.push(Value::String(format!(
                        "[{} more items]",
                        items.len() - MAX_ITEMS
                    )));
                }
                Value::Array(out)
            }
            Value::String(text) => Value::String(clip(text)),
            other => other.clone(),
        }
    }

    /// The redacted copy of a tool result's wire form: JSON text blocks are parsed and redacted,
    /// binary blocks are replaced by a note with their size.
    #[must_use]
    pub fn result(&self, result: &Value) -> Value {
        let mut out = Map::new();
        if let Some(Value::Array(blocks)) = result.get("content") {
            let blocks = blocks
                .iter()
                .take(MAX_ITEMS)
                .map(|block| self.block(block))
                .collect();
            out.insert("content".into(), Value::Array(blocks));
        }
        if let Some(structured) = result.get("structuredContent") {
            out.insert("structuredContent".into(), self.value(structured));
        }
        if let Some(error) = result.get("isError") {
            out.insert("isError".into(), error.clone());
        }
        Value::Object(out)
    }

    fn block(&self, block: &Value) -> Value {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                let text = block
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match serde_json::from_str::<Value>(text) {
                    Ok(parsed) if parsed.is_object() || parsed.is_array() => {
                        serde_json::json!({ "type": "text", "json": self.value(&parsed) })
                    }
                    _ => serde_json::json!({ "type": "text", "text": clip(text) }),
                }
            }
            Some(kind @ ("image" | "audio")) => {
                let size = block
                    .get("data")
                    .and_then(Value::as_str)
                    .map_or(0, str::len);
                serde_json::json!({ "type": kind, "mimeType": block.get("mimeType"), "omitted_base64_chars": size })
            }
            Some("resource") => {
                let mut resource = block.get("resource").cloned().unwrap_or_default();
                if let Some(object) = resource.as_object_mut()
                    && let Some(blob) = object.remove("blob")
                {
                    object.insert(
                        "omitted_base64_chars".into(),
                        Value::from(blob.as_str().map_or(0, str::len)),
                    );
                }
                serde_json::json!({ "type": "resource", "resource": self.value(&resource) })
            }
            _ => self.value(block),
        }
    }

    /// Clip and mask free text such as an error message: anything after a secret-looking word and
    /// `=` or `:` is masked.
    #[must_use]
    pub fn text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for word in text.split_inclusive(char::is_whitespace) {
            let trimmed = word.trim_end();
            if let Some((key, _)) = trimmed.split_once(['=', ':'])
                && self.is_secret(key)
            {
                out.push_str(key);
                out.push_str("=[redacted]");
                out.push_str(&word[trimmed.len()..]);
            } else {
                out.push_str(word);
            }
        }
        clip(&out)
    }
}

fn clip(text: &str) -> String {
    if text.chars().count() <= MAX_STRING {
        return text.to_owned();
    }
    let clipped: String = text.chars().take(MAX_STRING).collect();
    format!("{clipped}… [clipped]")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_secret_keys_at_any_depth() {
        let redactor = Redactor::default();
        let out = redactor.value(&json!({
            "name": "x",
            "Password": "hunter2",
            "nested": { "api_key": "k", "client_secret": "s", "keep": 1 },
            "list": [{ "card_number": "4111" }],
            "empty_token": null
        }));
        assert_eq!(out["Password"], "[redacted]");
        assert_eq!(out["nested"]["api_key"], "[redacted]");
        assert_eq!(out["nested"]["client_secret"], "[redacted]");
        assert_eq!(out["nested"]["keep"], 1);
        assert_eq!(out["list"][0]["card_number"], "[redacted]");
        assert_eq!(out["empty_token"], Value::Null);
        assert_eq!(out["name"], "x");
    }

    #[test]
    fn clips_strings_lists_and_depth() {
        let redactor = Redactor::default();
        let long = "a".repeat(600);
        let out = redactor.value(&json!({ "text": long, "items": (0..15).collect::<Vec<_>>() }));
        assert!(out["text"].as_str().unwrap().ends_with("[clipped]"));
        assert_eq!(out["items"].as_array().unwrap().len(), 11);
        assert_eq!(out["items"][10], "[5 more items]");
        let deep = json!({"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}});
        let out = redactor.value(&deep);
        assert_eq!(out["a"]["b"]["c"]["d"]["e"]["f"], "[too deep]");
    }

    #[test]
    fn redacts_results_and_drops_binary() {
        let redactor = Redactor::default();
        let result = json!({
            "content": [
                { "type": "text", "text": "{\"token\":\"abc\",\"id\":1}" },
                { "type": "image", "data": "AAAA", "mimeType": "image/png" },
                { "type": "resource", "resource": { "uri": "x", "blob": "BBBBBB" } }
            ],
            "structuredContent": { "secret": "s", "id": 1 },
            "isError": false
        });
        let out = redactor.result(&result);
        assert_eq!(out["content"][0]["json"]["token"], "[redacted]");
        assert_eq!(out["content"][1]["omitted_base64_chars"], 4);
        assert_eq!(out["content"][2]["resource"]["omitted_base64_chars"], 6);
        assert!(out["content"][2]["resource"].get("blob").is_none());
        assert_eq!(out["structuredContent"]["secret"], "[redacted]");
    }

    #[test]
    fn masks_secrets_in_free_text() {
        let redactor = Redactor::new(vec!["password".into()]);
        assert_eq!(
            redactor.text("login failed password=hunter2 for x"),
            "login failed password=[redacted] for x"
        );
    }
}
