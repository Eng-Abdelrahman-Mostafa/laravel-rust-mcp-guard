//! The signed download and upload endpoints. They carry their own signatures, so they run
//! without a session or a bearer token.
//!
//! A link works on the tenant's own domain and on a central domain (a route without tenant
//! middleware), never on another tenant's domain.

use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::routing::Params;
use serde_json::{Value, json};

use crate::approval::routes::{query, service};
use crate::db::now;

fn foreign_tenant(tenant: &str) -> bool {
    let current = crate::tenant::current();
    !current.is_empty() && current != tenant
}

/// `GET /mcp/files/download?token=...`: stream a file a tool offered.
pub async fn download(request: Request) -> laravel::Result<Response> {
    let query = query(&request);
    let token = query.get("token").ok_or_else(|| laravel::abort(404))?;
    let payload = crate::crypto::unseal("download", token)?.ok_or_else(|| laravel::abort(403))?;
    let text = |key: &str| payload.get(key).and_then(Value::as_str).map(str::to_owned);
    let expires = payload.get("e").and_then(Value::as_i64).unwrap_or(0);
    if expires <= now() {
        return Err(laravel::abort_with(410, "This download link has expired."));
    }
    let tenant = text("t").unwrap_or_default();
    if foreign_tenant(&tenant) {
        return Err(laravel::abort(404));
    }
    let path = crate::files::clean_path(&text("p").unwrap_or_default())
        .map_err(|_| laravel::abort(404))?;
    let prefix = crate::tenant::storage_prefix_of(&tenant);
    if !prefix.is_empty() && !path.starts_with(&prefix) {
        return Err(laravel::abort(404));
    }
    let disk = super::disk(text("d").as_deref())?;
    if !disk.exists(&path).await? {
        return Err(laravel::abort(404));
    }
    let mut response = disk.download(&path)?;
    if let Some(name) = text("f") {
        response = response.name(name);
    }
    if let Some(mime) = text("m") {
        response = response.content_type(mime);
    }
    Ok(response
        .into_response()
        .with_header("cache-control", "private, no-store")
        .with_header("x-content-type-options", "nosniff")
        .with_header("content-security-policy", "default-src 'none'; sandbox"))
}

/// `PUT /mcp/files/upload/{id}?expires=..&signature=..`: receive the bytes of a presigned upload.
pub async fn upload(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let service = service().await?;
    let query = query(&request);
    let expires: i64 = query
        .get("expires")
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| laravel::abort(403))?;
    let signature = query.get("signature").ok_or_else(|| laravel::abort(403))?;
    if !crate::crypto::verify("upload", format!("{id}|{expires}").as_bytes(), signature)? {
        return Err(laravel::abort(403));
    }
    if expires <= now() {
        return Err(laravel::abort_with(410, "This upload URL has expired."));
    }
    let row = laravel::db::query!(
        crate::db::CENTRAL,
        "SELECT * FROM mcp_uploads WHERE id = {id} AND status = 'pending'"
    )
    .select_one()
    .await?
    .ok_or_else(|| laravel::abort(404))?;
    let tenant: String = row.try_get("tenant_id")?;
    if foreign_tenant(&tenant) {
        return Err(laravel::abort(404));
    }
    let path: String = row.try_get("path")?;
    let filename: String = row.try_get("filename")?;
    let max_bytes: i64 = row.try_get("max_bytes")?;
    let mime_types: String = row.try_get("mime_types")?;
    let body = request.content().cloned().unwrap_or_default();
    if body.is_empty() {
        return Err(laravel::abort_with(422, "The upload is empty."));
    }
    if body.len() as u64 > u64::try_from(max_bytes).unwrap_or(0) {
        return Err(laravel::abort_with(
            413,
            format!("Uploads are limited to {max_bytes} bytes."),
        ));
    }
    let claimed = request
        .header("content-type")
        .filter(|value| *value != "application/octet-stream");
    let mime = crate::files::detect_mime(&body, &filename, claimed)
        .map_err(|error| laravel::abort_with(422, error.safe_message()))?;
    let allowed: Vec<String> = serde_json::from_str(&mime_types).unwrap_or_default();
    let mut rules = crate::files::FileRules::new();
    rules.mime_types = allowed;
    if !rules.accepts(&mime) {
        return Err(laravel::abort_with(
            415,
            format!("{mime} files aren't accepted."),
        ));
    }
    let disk = super::disk(service.config.disk.as_deref())?;
    disk.put(&path, body.to_vec()).await?;
    let size = i64::try_from(body.len()).unwrap_or(i64::MAX);
    let changed = laravel::db::query!(crate::db::CENTRAL,
        "UPDATE mcp_uploads SET status = 'uploaded', size = {size}, mime_type = {mime} WHERE id = {id} AND status = 'pending'"
    )
    .update()
    .await?;
    if changed != 1 {
        let _ = disk.delete(&path).await;
        return Err(laravel::abort_with(
            409,
            "This upload was already completed.",
        ));
    }
    Ok(Json(json!({ "upload_id": id, "size": size, "mime_type": mime })).into_response())
}
