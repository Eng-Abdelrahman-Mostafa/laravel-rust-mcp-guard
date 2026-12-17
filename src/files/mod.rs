//! Files in and out of tool calls.
//!
//! In: a tool takes a [`FileInput`] argument, which the client fills with base64 content, a public
//! URL, or the id of a presigned upload (`request_upload`). [`Files::receive`] enforces the size
//! and type rules, checks the content against its declared type, and runs the virus-scan hook.
//!
//! Out: [`Files::download`] returns a [`FileOutput`] that the client receives as a resource link
//! to a signed, short-lived download URL; the file is streamed from storage and never inlined
//! unless it is small and the tool asks for it.
//!
//! Paths are checked for traversal, and in tenant context everything lives under
//! `tenants/{id}/`.

pub mod fetch;
pub mod routes;

use std::sync::Arc;

use base64::Engine;
use futures::future::BoxFuture;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::context::ToolContext;
use crate::db::{iso, now};
use crate::error::{ToolError, ToolResult};
use crate::protocol::{Content, ResourceContents};

pub use fetch::FetchPolicy;

/// A file argument.
///
/// ```ignore
/// #[derive(Deserialize, JsonSchema)]
/// struct Import { file: mcp::FileInput }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(untagged)]
#[non_exhaustive]
pub enum FileInput {
    /// The content, base64 encoded (a `data:` URL works too). For small files.
    Base64 {
        /// The content.
        base64: String,
        /// The file's name.
        filename: String,
        /// The MIME type the client claims.
        #[serde(default)]
        mime_type: Option<String>,
    },
    /// A public https URL to download the file from.
    Url {
        /// The URL.
        url: String,
        /// The file's name, when the URL doesn't end with it.
        #[serde(default)]
        filename: Option<String>,
    },
    /// The id `request_upload` returned, after the bytes were PUT to its URL.
    Upload {
        /// The upload id.
        upload_id: String,
    },
}

/// What a tool accepts.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FileRules {
    /// The largest size, in bytes.
    pub max_bytes: u64,
    /// Accepted MIME types; `image/*` matches a family. Empty accepts any type.
    pub mime_types: Vec<String>,
}

impl Default for FileRules {
    fn default() -> Self {
        Self {
            max_bytes: 10 * 1024 * 1024,
            mime_types: Vec::new(),
        }
    }
}

impl FileRules {
    /// The default rules: 10 MiB, any type.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the largest size.
    #[must_use]
    pub fn max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Accept a MIME type or family (`image/*`).
    #[must_use]
    pub fn allow(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_types.push(mime_type.into().to_ascii_lowercase());
        self
    }

    /// Whether a MIME type is accepted.
    #[must_use]
    pub fn accepts(&self, mime_type: &str) -> bool {
        let mime_type = mime_type.to_ascii_lowercase();
        self.mime_types.is_empty()
            || self
                .mime_types
                .iter()
                .any(|allowed| match allowed.strip_suffix("/*") {
                    Some(family) => mime_type.split('/').next() == Some(family),
                    None => *allowed == mime_type,
                })
    }
}

/// A file received from the client, checked and scanned.
#[derive(Clone)]
#[non_exhaustive]
pub struct ReceivedFile {
    /// A safe file name.
    pub filename: String,
    /// The MIME type, from the content when it can be recognized.
    pub mime_type: String,
    /// The content.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for ReceivedFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReceivedFile")
            .field("filename", &self.filename)
            .field("mime_type", &self.mime_type)
            .field("size", &self.bytes.len())
            .finish()
    }
}

impl ReceivedFile {
    /// The size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
}

/// The verdict of a virus scan.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanVerdict {
    /// Nothing found.
    Clean,
    /// Refuse the file, with a reason.
    Infected(String),
}

/// Scans received files, for example with ClamAV.
pub trait Scanner: Send + Sync + 'static {
    /// Scan the file.
    fn scan<'a>(&'a self, file: &'a ReceivedFile) -> BoxFuture<'a, laravel::Result<ScanVerdict>>;
}

struct FnScanner<F>(F);

impl<F, Fut> Scanner for FnScanner<F>
where
    F: Fn(ReceivedFile) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = laravel::Result<ScanVerdict>> + Send + 'static,
{
    fn scan<'a>(&'a self, file: &'a ReceivedFile) -> BoxFuture<'a, laravel::Result<ScanVerdict>> {
        Box::pin((self.0)(file.clone()))
    }
}

/// A scanner from a closure.
pub fn scanner_fn<F, Fut>(function: F) -> Arc<dyn Scanner>
where
    F: Fn(ReceivedFile) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = laravel::Result<ScanVerdict>> + Send + 'static,
{
    Arc::new(FnScanner(function))
}

/// A file a tool returns.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FileOutput {
    /// The file's name.
    pub name: String,
    /// The download URL, or a resource URI.
    pub uri: String,
    /// The MIME type.
    pub mime_type: Option<String>,
    /// The size in bytes.
    pub size: Option<u64>,
    /// When the link expires.
    pub expires_at: Option<i64>,
    /// Content sent inline instead of the link (small files only).
    pub inline: Option<Content>,
}

impl FileOutput {
    /// The content blocks of the result.
    #[must_use]
    pub fn into_content(self) -> Vec<Content> {
        if let Some(inline) = self.inline {
            return vec![inline];
        }
        let mut text = format!("{} is ready: {}", self.name, self.uri);
        if let Some(expires) = self.expires_at {
            text.push_str(&format!(" (the link works until {})", iso(expires)));
        }
        vec![
            Content::ResourceLink {
                uri: self.uri,
                name: self.name,
                description: None,
                mime_type: self.mime_type,
                size: self.size,
            },
            Content::text(text),
        ]
    }
}

/// Reject absolute paths, backslashes, NUL bytes and `.`/`..` segments.
///
/// # Errors
///
/// [`ToolError::Denied`] for an unsafe path.
pub fn clean_path(path: &str) -> ToolResult<String> {
    let trimmed = path.trim();
    let unsafe_path = trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains("//")
        || trimmed.split('/').any(|segment| {
            segment.is_empty() || segment == "." || segment == ".." || segment.contains(':')
        });
    if unsafe_path {
        return Err(ToolError::denied("That file path isn't allowed."));
    }
    Ok(trimmed.to_owned())
}

/// A file name safe to store and show: the last path segment, without control characters and
/// separators, at most 150 characters.
#[must_use]
pub fn clean_filename(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last
        .chars()
        .filter(|character| !character.is_control())
        .map(|character| {
            if matches!(character, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                character
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').to_owned();
    let cleaned: String = cleaned
        .chars()
        .rev()
        .take(150)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if cleaned.is_empty() {
        "file".into()
    } else {
        cleaned
    }
}

fn extension_mime(filename: &str) -> Option<&'static str> {
    let extension = filename.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match extension.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "txt" => "text/plain",
        "csv" => "text/csv",
        "json" => "application/json",
        "md" => "text/markdown",
        "html" | "htm" => "text/html",
        "xml" => "application/xml",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "mp4" => "video/mp4",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "exe" | "dll" => "application/x-msdownload",
        _ => return None,
    })
}

fn is_zip_based(mime_type: &str) -> bool {
    mime_type == "application/zip" || mime_type.starts_with("application/vnd.openxmlformats")
}

/// Decide a file's MIME type from its content, its name and the client's claim, refusing content
/// that contradicts its name or claim.
///
/// # Errors
///
/// [`ToolError::InvalidArguments`] when the content doesn't match.
pub fn detect_mime(bytes: &[u8], filename: &str, claimed: Option<&str>) -> ToolResult<String> {
    let sniffed = infer::get(bytes).map(|kind| kind.mime_type().to_owned());
    let by_name = extension_mime(filename);
    let claimed = claimed
        .map(|claimed| {
            claimed
                .split(';')
                .next()
                .unwrap_or(claimed)
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|claimed| !claimed.is_empty());
    if let Some(sniffed) = &sniffed {
        let compatible =
            |other: &str| other == sniffed || (is_zip_based(other) && is_zip_based(sniffed));
        if let Some(by_name) = by_name
            && !compatible(by_name)
        {
            return Err(ToolError::invalid(format!(
                "{filename} looks like {sniffed}, which doesn't match its extension."
            )));
        }
        if let Some(claimed) = &claimed
            && !compatible(claimed)
        {
            return Err(ToolError::invalid(format!(
                "The file looks like {sniffed}, not {claimed}."
            )));
        }
        if is_zip_based(sniffed)
            && let Some(by_name) = by_name
        {
            return Ok(by_name.to_owned());
        }
        return Ok(sniffed.clone());
    }
    // Content without a signature: text formats. Refuse a binary claim the bytes don't support.
    let looks_text = std::str::from_utf8(bytes).is_ok();
    let candidate = claimed
        .or_else(|| by_name.map(str::to_owned))
        .unwrap_or_else(|| {
            if looks_text {
                "text/plain".into()
            } else {
                "application/octet-stream".into()
            }
        });
    let textual = candidate.starts_with("text/")
        || matches!(
            candidate.as_str(),
            "application/json" | "application/xml" | "image/svg+xml"
        );
    if textual && !looks_text {
        return Err(ToolError::invalid(format!(
            "The file isn't valid text, so it can't be {candidate}."
        )));
    }
    if !textual
        && infer::is_image(bytes) != candidate.starts_with("image/")
        && candidate.starts_with("image/")
    {
        return Err(ToolError::invalid(format!(
            "The file isn't a recognizable {candidate}."
        )));
    }
    Ok(candidate)
}

fn decode_base64(text: &str) -> ToolResult<Vec<u8>> {
    let payload = match text.strip_prefix("data:") {
        Some(rest) => rest.split_once(',').map_or(rest, |(_, data)| data),
        None => text,
    };
    let compact: String = payload
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(compact.as_bytes()))
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(compact.trim_end_matches('=').as_bytes())
        })
        .map_err(|_| ToolError::invalid("The file's base64 content can't be decoded."))
}

pub(crate) fn disk(name: Option<&str>) -> laravel::Result<laravel::storage::Disk> {
    match name {
        Some(name) => laravel::storage::disk(name),
        None => laravel::storage::default_disk(),
    }
}

/// File helpers bound to one call's user and tenant.
#[derive(Debug, Clone)]
pub struct Files {
    context: ToolContext,
}

impl Files {
    pub(crate) fn new(context: ToolContext) -> Self {
        Self { context }
    }

    fn config(&self) -> crate::config::McpConfig {
        self.context
            .service()
            .map(|service| service.config.clone())
            .or_else(|| laravel::config().get::<crate::config::McpConfig>().cloned())
            .unwrap_or_default()
    }

    fn disk(&self) -> ToolResult<laravel::storage::Disk> {
        disk(self.config().disk.as_deref()).map_err(|error| ToolError::internal(error.to_string()))
    }

    /// Receive a file argument, checking it against `rules`.
    ///
    /// # Errors
    ///
    /// A refusal the model can read: too large, wrong type, content that contradicts its name,
    /// an unsafe URL, an unknown upload, or a scan hit.
    pub async fn receive(&self, input: &FileInput, rules: &FileRules) -> ToolResult<ReceivedFile> {
        let (bytes, filename, claimed) = match input {
            FileInput::Base64 {
                base64,
                filename,
                mime_type,
            } => {
                if (base64.len() as u64).saturating_mul(3) / 4 > rules.max_bytes.saturating_add(3) {
                    return Err(ToolError::invalid(format!(
                        "The file is larger than {} bytes.",
                        rules.max_bytes
                    )));
                }
                (decode_base64(base64)?, filename.clone(), mime_type.clone())
            }
            FileInput::Url { url, filename } => {
                let policy = self
                    .context
                    .service()
                    .map(|service| service.fetch)
                    .unwrap_or_default();
                let fetched = fetch::fetch(url, rules.max_bytes, &policy).await?;
                let name = filename
                    .clone()
                    .or(fetched.filename)
                    .unwrap_or_else(|| "download".into());
                (fetched.bytes, name, fetched.content_type)
            }
            FileInput::Upload { upload_id } => self.take_upload(upload_id, rules).await?,
        };
        if bytes.len() as u64 > rules.max_bytes {
            return Err(ToolError::invalid(format!(
                "The file is larger than {} bytes.",
                rules.max_bytes
            )));
        }
        if bytes.is_empty() {
            return Err(ToolError::invalid("The file is empty."));
        }
        let filename = clean_filename(&filename);
        let mime_type = detect_mime(&bytes, &filename, claimed.as_deref())?;
        if !rules.accepts(&mime_type) {
            return Err(ToolError::invalid(format!(
                "{mime_type} files aren't accepted here. Accepted: {}.",
                rules.mime_types.join(", ")
            )));
        }
        let file = ReceivedFile {
            filename,
            mime_type,
            bytes,
        };
        if let Some(scanner) = self
            .context
            .service()
            .and_then(|service| service.scanner.clone())
        {
            match scanner.scan(&file).await {
                Ok(ScanVerdict::Clean) => {}
                Ok(ScanVerdict::Infected(reason)) => {
                    return Err(ToolError::denied(format!(
                        "The file was refused by the virus scan: {reason}"
                    )));
                }
                Err(error) => return Err(ToolError::internal(error.to_string())),
            }
        }
        Ok(file)
    }

    async fn take_upload(
        &self,
        id: &str,
        rules: &FileRules,
    ) -> ToolResult<(Vec<u8>, String, Option<String>)> {
        let tenant = crate::tenant::current();
        let user = self.context.user_id().to_owned();
        let at = now();
        let row = laravel::db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_uploads WHERE id = {id} AND tenant_id = {tenant} AND user_id = {user}"
        )
        .select_one()
        .await
        .map_err(|error| ToolError::internal(error.to_string()))?
        .ok_or_else(|| ToolError::not_found("Unknown upload id."))?;
        let status: String = row
            .try_get("status")
            .map_err(|error| ToolError::internal(error.to_string()))?;
        let expires_at: i64 = row
            .try_get("expires_at")
            .map_err(|error| ToolError::internal(error.to_string()))?;
        if status != "used" && expires_at < at {
            return Err(ToolError::invalid(
                "That upload expired. Call request_upload again.",
            ));
        }
        if status != "uploaded" {
            return Err(ToolError::invalid(if status == "pending" {
                "Nothing was uploaded to that URL yet."
            } else {
                "That upload was already used."
            }));
        }
        let path: String = row
            .try_get("path")
            .map_err(|error| ToolError::internal(error.to_string()))?;
        let filename: String = row
            .try_get("filename")
            .map_err(|error| ToolError::internal(error.to_string()))?;
        let mime: Option<String> = crate::db::opt(&row, "mime_type");
        let claimed = laravel::db::query!(
            crate::db::CENTRAL,
            "UPDATE mcp_uploads SET status = 'used' WHERE id = {id} AND status = 'uploaded'"
        )
        .update()
        .await
        .map_err(|error| ToolError::internal(error.to_string()))?;
        if claimed != 1 {
            return Err(ToolError::invalid("That upload was already used."));
        }
        let disk = self.disk()?;
        let bytes = disk
            .get_with_limit(&path, rules.max_bytes.saturating_add(1))
            .await
            .map_err(|_| {
                ToolError::invalid(format!(
                    "The file is larger than {} bytes.",
                    rules.max_bytes
                ))
            })?;
        let _ = disk.delete(&path).await;
        Ok((bytes.to_vec(), filename, mime))
    }

    /// Store a received file under `directory` (in the tenant's folder), returning its path.
    ///
    /// # Errors
    ///
    /// Fails for an unsafe directory or a storage error.
    pub async fn store(&self, file: &ReceivedFile, directory: &str) -> ToolResult<String> {
        let directory = clean_path(directory)?;
        let path = format!(
            "{}{directory}/{}-{}",
            crate::tenant::storage_prefix(),
            uuid::Uuid::now_v7(),
            file.filename
        );
        self.disk()?
            .put(&path, file.bytes.clone())
            .await
            .map_err(|error| ToolError::internal(error.to_string()))?;
        Ok(path)
    }

    fn tenant_path(path: &str) -> ToolResult<String> {
        let path = clean_path(path)?;
        let prefix = crate::tenant::storage_prefix();
        if prefix.is_empty() || path.starts_with(&prefix) {
            Ok(path)
        } else {
            Ok(format!("{prefix}{path}"))
        }
    }

    /// Offer a stored file for download: a resource link to a signed URL that works for the
    /// configured minutes and streams the file.
    ///
    /// # Errors
    ///
    /// Fails for an unsafe or missing path.
    pub async fn download(&self, path: &str, filename: Option<&str>) -> ToolResult<FileOutput> {
        let path = Self::tenant_path(path)?;
        let config = self.config();
        let disk = self.disk()?;
        let metadata = disk
            .metadata(&path)
            .await
            .map_err(|_| ToolError::not_found("That file doesn't exist."))?;
        let name =
            clean_filename(filename.unwrap_or_else(|| path.rsplit('/').next().unwrap_or("file")));
        let expires = now() + config.download_ttl_seconds.max(1);
        let token = crate::crypto::seal(
            "download",
            &json!({
                "p": path,
                "d": config.disk,
                "t": crate::tenant::current(),
                "f": name,
                "m": metadata.content_type,
                "e": expires,
            }),
        )
        .map_err(|error| ToolError::internal(error.to_string()))?;
        let uri = format!(
            "{}{}/files/download?token={}",
            self.context.base_url(),
            config.prefix(),
            url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>()
        );
        Ok(FileOutput {
            name,
            uri,
            mime_type: metadata.content_type.clone(),
            size: Some(metadata.size),
            expires_at: Some(expires),
            inline: None,
        })
    }

    /// Like [`download`](Self::download), but send small images and text inline (up to the
    /// configured inline limit) instead of a link.
    ///
    /// # Errors
    ///
    /// Fails for an unsafe or missing path.
    pub async fn inline_or_link(
        &self,
        path: &str,
        filename: Option<&str>,
    ) -> ToolResult<FileOutput> {
        let mut output = self.download(path, filename).await?;
        let limit = self.config().inline_max_bytes as u64;
        let mime = output.mime_type.clone().unwrap_or_default();
        if output.size.is_some_and(|size| size <= limit) {
            let bytes = self
                .disk()?
                .get_with_limit(&Self::tenant_path(path)?, limit)
                .await
                .map_err(|error| ToolError::internal(error.to_string()))?;
            if mime.starts_with("image/") {
                output.inline = Some(Content::Image {
                    data: base64::engine::general_purpose::STANDARD.encode(&bytes),
                    mime_type: mime,
                });
            } else if let Ok(text) = std::str::from_utf8(&bytes) {
                output.inline = Some(Content::Resource {
                    resource: ResourceContents::text(output.uri.clone(), mime_or_text(&mime), text),
                });
            }
        }
        Ok(output)
    }

    /// Create a presigned upload: the client PUTs the bytes to the returned URL, then passes
    /// `{ "upload_id": ... }` as a [`FileInput`].
    ///
    /// # Errors
    ///
    /// A refusal for a file that is too large or of a refused type.
    pub async fn request_upload(
        &self,
        filename: &str,
        mime_type: Option<&str>,
        size: Option<u64>,
        rules: &FileRules,
    ) -> ToolResult<Value> {
        let config = self.config();
        let max = rules.max_bytes.min(config.upload_max_bytes);
        if size.is_some_and(|size| size > max) {
            return Err(ToolError::invalid(format!(
                "Uploads are limited to {max} bytes."
            )));
        }
        if let Some(mime_type) = mime_type
            && !rules.accepts(mime_type)
        {
            return Err(ToolError::invalid(format!(
                "{mime_type} files aren't accepted."
            )));
        }
        let id = uuid::Uuid::now_v7().to_string();
        let tenant = crate::tenant::current();
        let user = self.context.user_id().to_owned();
        let token_id = self.context.principal().token_id;
        let filename = clean_filename(filename);
        let path = format!("{}mcp/uploads/{id}", crate::tenant::storage_prefix());
        let created = now();
        let expires = created + config.upload_ttl_seconds.max(1);
        let mime_types = serde_json::to_string(&rules.mime_types).unwrap_or_else(|_| "[]".into());
        let max_bytes = i64::try_from(max).unwrap_or(i64::MAX);
        laravel::db::query!(crate::db::CENTRAL, "INSERT INTO mcp_uploads (id, tenant_id, user_id, token_id, path, filename, max_bytes, mime_types, status, expires_at, created_at)
             VALUES ({id}, {tenant}, {user}, {token_id}, {path}, {filename}, {max_bytes}, {mime_types}, 'pending', {expires}, {created})"
        )
        .insert()
        .await
        .map_err(|error| ToolError::internal(error.to_string()))?;
        let signature = crate::crypto::sign("upload", format!("{id}|{expires}").as_bytes())
            .map_err(|error| ToolError::internal(error.to_string()))?;
        let url = format!(
            "{}{}/files/upload/{id}?expires={expires}&signature={signature}",
            self.context.base_url(),
            config.prefix()
        );
        Ok(json!({
            "upload_id": id,
            "url": url,
            "method": "PUT",
            "headers": { "Content-Type": mime_type.unwrap_or("application/octet-stream") },
            "max_bytes": max,
            "expires_at": iso(expires),
            "next": "PUT the raw file bytes to `url`, then pass {\"upload_id\": \"...\"} as the file argument.",
        }))
    }
}

fn mime_or_text(mime: &str) -> String {
    if mime.is_empty() {
        "text/plain".into()
    } else {
        mime.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
    ];

    #[test]
    fn paths_and_names_are_cleaned() {
        assert!(clean_path("reports/2026/a.pdf").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../b",
            "a\\b",
            "a//b",
            "a/./b",
            "c:/x",
            "a\0b",
        ] {
            assert!(clean_path(bad).is_err(), "{bad:?}");
        }
        assert_eq!(clean_filename("../../etc/passwd"), "passwd");
        assert_eq!(clean_filename("C:\\Users\\x\\report?.pdf"), "report_.pdf");
        assert_eq!(clean_filename(".htaccess"), "htaccess");
        assert_eq!(clean_filename(""), "file");
        assert_eq!(
            clean_filename(&format!("{}.txt", "a".repeat(300))).len(),
            150
        );
    }

    #[test]
    fn mime_types_come_from_content() {
        assert_eq!(
            detect_mime(PNG, "a.png", Some("image/png")).unwrap(),
            "image/png"
        );
        assert_eq!(detect_mime(PNG, "a", None).unwrap(), "image/png");
        assert!(detect_mime(PNG, "a.pdf", None).is_err());
        assert!(detect_mime(PNG, "a.png", Some("application/pdf")).is_err());
        assert_eq!(
            detect_mime(b"a,b\n1,2", "data.csv", None).unwrap(),
            "text/csv"
        );
        assert_eq!(detect_mime(b"hello", "notes", None).unwrap(), "text/plain");
        assert!(detect_mime(&[0xff, 0xfe, 0x00, 0x81], "notes.txt", None).is_err());
        assert!(detect_mime(b"not an image", "photo.jpg", None).is_err());
    }

    #[test]
    fn rules_match_families() {
        let rules = FileRules::new().allow("image/*").allow("application/pdf");
        assert!(rules.accepts("image/png"));
        assert!(rules.accepts("application/pdf"));
        assert!(!rules.accepts("text/plain"));
        assert!(FileRules::new().accepts("anything/at-all"));
    }

    #[test]
    fn base64_accepts_data_urls_and_variants() {
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVsbG8").unwrap(), b"hello");
        assert_eq!(
            decode_base64("data:text/plain;base64,aGVs\nbG8=").unwrap(),
            b"hello"
        );
        assert!(decode_base64("***").is_err());
    }

    #[test]
    fn file_inputs_parse_untagged() {
        let input: FileInput = serde_json::from_value(json!({ "upload_id": "x" })).unwrap();
        assert_eq!(
            input,
            FileInput::Upload {
                upload_id: "x".into()
            }
        );
        let input: FileInput =
            serde_json::from_value(json!({ "url": "https://x.test/a.png" })).unwrap();
        assert!(matches!(input, FileInput::Url { .. }));
        let input: FileInput =
            serde_json::from_value(json!({ "base64": "aGk=", "filename": "a.txt" })).unwrap();
        assert!(matches!(input, FileInput::Base64 { .. }));
    }

    #[test]
    fn outputs_become_links() {
        let output = FileOutput {
            name: "report.pdf".into(),
            uri: "https://app.test/mcp/files/download?token=x".into(),
            mime_type: Some("application/pdf".into()),
            size: Some(10),
            expires_at: Some(0),
            inline: None,
        };
        let content = output.into_content();
        assert!(matches!(content[0], Content::ResourceLink { .. }));
        assert!(matches!(content[1], Content::Text { .. }));
    }
}
