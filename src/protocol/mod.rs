//! JSON-RPC framing, protocol revisions, error codes and the MCP result types.

mod types;

pub use types::{
    Annotations, CallToolResult, Content, PromptArgument, PromptMessage, PromptResult,
    ResourceContents, Role,
};

use serde_json::{Map, Value, json};

/// The protocol revision this crate implements natively (stateless).
pub const MODERN_VERSION: &str = "2026-07-28";
/// Every modern revision the server accepts.
pub const MODERN_VERSIONS: &[&str] = &[MODERN_VERSION];
/// Earlier revisions served through the `initialize` handshake and sessions, newest first.
pub const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
/// The revision a legacy request without a version header is treated as.
pub const DEFAULT_LEGACY_VERSION: &str = "2025-03-26";

/// The `_meta` key carrying the protocol revision of a modern request.
pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// The `_meta` key carrying the client's capabilities.
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// The `_meta` key carrying the client's name and version.
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
/// The `_meta` key carrying the server's name and version on every result.
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
/// The `_meta` key of a subscription id.
pub const META_SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";
/// The tasks extension identifier.
pub const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";

/// JSON-RPC and MCP error codes.
pub mod code {
    /// Invalid JSON.
    pub const PARSE_ERROR: i64 = -32700;
    /// Not a valid request object.
    pub const INVALID_REQUEST: i64 = -32600;
    /// Unknown method.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// Invalid parameters, unknown tool, prompt or resource.
    pub const INVALID_PARAMS: i64 = -32602;
    /// Internal error.
    pub const INTERNAL_ERROR: i64 = -32603;
    /// A header disagrees with the body.
    pub const HEADER_MISMATCH: i64 = -32020;
    /// The client lacks a capability the request needs.
    pub const MISSING_CAPABILITY: i64 = -32021;
    /// The requested protocol revision isn't supported.
    pub const UNSUPPORTED_VERSION: i64 = -32022;
}

/// A JSON-RPC error, with the HTTP status the transport answers with.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct RpcError {
    /// The JSON-RPC error code.
    pub code: i64,
    /// A human-readable message.
    pub message: String,
    /// Extra data.
    pub data: Option<Value>,
    /// The HTTP status of the response carrying the error.
    pub status: u16,
}

impl RpcError {
    /// An error with the given code and message, answered with HTTP 200.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
            status: 200,
        }
    }

    /// `-32602`.
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_PARAMS, message)
    }

    /// `-32600`.
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_REQUEST, message).status(400)
    }

    /// `-32601`, answered with HTTP 404.
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            code::METHOD_NOT_FOUND,
            format!("Method not found: {method}"),
        )
        .status(404)
    }

    /// `-32603` with a reference the server log carries.
    pub fn internal(reference: &str) -> Self {
        Self::new(
            code::INTERNAL_ERROR,
            format!("Internal error (reference {reference})."),
        )
    }

    /// `-32020`, answered with HTTP 400.
    pub fn header_mismatch(message: impl Into<String>) -> Self {
        Self::new(code::HEADER_MISMATCH, message).status(400)
    }

    /// `-32022` with the supported and requested versions, answered with HTTP 400.
    pub fn unsupported_version(requested: &str, supported: &[&str]) -> Self {
        Self::new(code::UNSUPPORTED_VERSION, "Unsupported protocol version")
            .data(json!({ "supported": supported, "requested": requested }))
            .status(400)
    }

    /// Set the HTTP status.
    #[must_use]
    pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// Set the data.
    #[must_use]
    pub fn data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    /// The JSON-RPC error object.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let Some(data) = &self.data {
            error["data"] = data.clone();
        }
        error
    }
}

/// One parsed JSON-RPC message from the client.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Incoming {
    /// A request, which gets a response.
    Request {
        /// The id, a string or a number.
        id: Value,
        /// The method.
        method: String,
        /// The params object (empty when absent).
        params: Map<String, Value>,
    },
    /// A notification.
    Notification {
        /// The method.
        method: String,
        /// The params object.
        params: Map<String, Value>,
    },
    /// A response to a server request.
    Response,
}

impl Incoming {
    /// Parse one message.
    ///
    /// # Errors
    ///
    /// `-32700` for invalid JSON, `-32600` for a batch or a malformed message.
    pub fn parse(body: &[u8]) -> Result<Self, RpcError> {
        let value: Value = serde_json::from_slice(body)
            .map_err(|_| RpcError::new(code::PARSE_ERROR, "Parse error").status(400))?;
        Self::from_value(value)
    }

    /// Interpret an already parsed message.
    ///
    /// # Errors
    ///
    /// `-32600` for a batch or a malformed message.
    pub fn from_value(value: Value) -> Result<Self, RpcError> {
        let Value::Object(mut object) = value else {
            return Err(RpcError::invalid_request(
                "Expected a single JSON-RPC message; batches are not supported",
            ));
        };
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(RpcError::invalid_request("jsonrpc must be \"2.0\""));
        }
        let params = match object.remove("params") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(params)) => params,
            Some(_) => return Err(RpcError::invalid_request("params must be an object")),
        };
        match (object.remove("method"), object.remove("id")) {
            (Some(Value::String(method)), Some(id)) => {
                if !(id.is_string() || id.is_i64() || id.is_u64()) {
                    return Err(RpcError::invalid_request(
                        "id must be a string or an integer",
                    ));
                }
                Ok(Self::Request { id, method, params })
            }
            (Some(Value::String(method)), None) => Ok(Self::Notification { method, params }),
            (None, Some(_)) if object.contains_key("result") || object.contains_key("error") => {
                Ok(Self::Response)
            }
            _ => Err(RpcError::invalid_request("Not a JSON-RPC request")),
        }
    }
}

/// A JSON-RPC success response.
#[must_use]
pub fn response(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// A JSON-RPC error response.
#[must_use]
pub fn error_response(id: Option<&Value>, error: &RpcError) -> Value {
    json!({ "jsonrpc": "2.0", "id": id.cloned().unwrap_or(Value::Null), "error": error.to_json() })
}

/// A JSON-RPC notification.
#[must_use]
pub fn notification(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "method": method, "params": params })
}

/// Decode an `Mcp-Name` header, which may be `=?base64?...?=` for names that aren't plain ASCII.
#[must_use]
pub fn decode_header_value(value: &str) -> Option<String> {
    use base64::Engine as _;
    if let Some(inner) = value
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(inner)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(inner))
            .ok()?;
        return String::from_utf8(bytes).ok();
    }
    Some(value.to_owned())
}

/// The name a request targets, which the `Mcp-Name` header must repeat.
#[must_use]
pub fn target_name<'a>(method: &str, params: &'a Map<String, Value>) -> Option<&'a str> {
    let key = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" => "uri",
        _ => return None,
    };
    params.get(key).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_requests_notifications_and_responses() {
        let request =
            Incoming::parse(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        assert!(matches!(request, Incoming::Request { ref method, .. } if method == "tools/list"));
        let note =
            Incoming::parse(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
        assert!(matches!(note, Incoming::Notification { .. }));
        let reply = Incoming::parse(br#"{"jsonrpc":"2.0","id":"a","result":{}}"#).unwrap();
        assert_eq!(reply, Incoming::Response);
    }

    #[test]
    fn refuses_batches_and_garbage() {
        let batch = Incoming::parse(br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#).unwrap_err();
        assert_eq!(batch.code, code::INVALID_REQUEST);
        assert_eq!(Incoming::parse(b"{").unwrap_err().code, code::PARSE_ERROR);
        let bad_id =
            Incoming::parse(br#"{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}"#).unwrap_err();
        assert_eq!(bad_id.code, code::INVALID_REQUEST);
        let no_version = Incoming::parse(br#"{"id":1,"method":"ping"}"#).unwrap_err();
        assert_eq!(no_version.code, code::INVALID_REQUEST);
    }

    #[test]
    fn decodes_base64_header_names() {
        assert_eq!(decode_header_value("plain").unwrap(), "plain");
        assert_eq!(
            decode_header_value("=?base64?w6nDqA==?=").unwrap(),
            "\u{e9}\u{e8}"
        );
        assert!(decode_header_value("=?base64?***?=").is_none());
    }

    #[test]
    fn errors_render_with_data_and_status() {
        let error = RpcError::unsupported_version("1999-01-01", MODERN_VERSIONS);
        assert_eq!(error.status, 400);
        let json = error.to_json();
        assert_eq!(json["code"], code::UNSUPPORTED_VERSION);
        assert_eq!(json["data"]["requested"], "1999-01-01");
        assert_eq!(RpcError::method_not_found("x").status, 404);
    }
}
