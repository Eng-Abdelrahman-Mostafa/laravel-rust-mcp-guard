//! Personal access tokens and OAuth-issued tokens, in `mcp_tokens`.
//!
//! Only the SHA-256 of a token is stored. A token is `mcp_` plus 43 random base64url characters;
//! the first 12 characters are kept as a prefix so the console can tell tokens apart.

use laravel::db::{self, Row};
use serde_json::{Value, json};

use super::scope::Scope;
use crate::crypto;
use crate::db::{iso, iso_opt, now, opt};

/// Where a token came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenSource {
    /// Created by the user in the console.
    Manual,
    /// Minted by the OAuth flow for a connected app.
    OAuth,
}

impl TokenSource {
    /// `manual` or `oauth`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::OAuth => "oauth",
        }
    }

    fn parse(text: &str) -> Self {
        if text == "oauth" {
            Self::OAuth
        } else {
            Self::Manual
        }
    }
}

/// A stored token, without its secret.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TokenRecord {
    /// The id.
    pub id: i64,
    /// The tenant (`""` centrally).
    pub tenant_id: String,
    /// The owner's id.
    pub user_id: String,
    /// The owner's morph type.
    pub user_type: String,
    /// The name.
    pub name: String,
    /// The first characters of the token.
    pub prefix: String,
    /// The scope.
    pub scope: Scope,
    /// Where it came from.
    pub source: TokenSource,
    /// The OAuth client holding it.
    pub client_id: Option<String>,
    /// The MCP endpoint URL it is bound to (OAuth `resource`).
    pub resource: Option<String>,
    /// When it expires (epoch seconds); `None` never.
    pub expires_at: Option<i64>,
    /// When the refresh token expires.
    pub refresh_expires_at: Option<i64>,
    /// When it was last used.
    pub last_used_at: Option<i64>,
    /// When it was revoked.
    pub revoked_at: Option<i64>,
    /// When it was created.
    pub created_at: i64,
}

impl TokenRecord {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        let scope: String = row.try_get("scope")?;
        let source: String = row.try_get("source")?;
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            user_id: row.try_get("user_id")?,
            user_type: row.try_get("user_type")?,
            name: row.try_get("name")?,
            prefix: row.try_get("prefix")?,
            scope: serde_json::from_str(&scope).unwrap_or(Scope::Limited {
                permissions: Default::default(),
                groups: Default::default(),
            }),
            source: TokenSource::parse(&source),
            client_id: opt(row, "client_id"),
            resource: opt(row, "resource"),
            expires_at: opt(row, "expires_at"),
            refresh_expires_at: opt(row, "refresh_expires_at"),
            last_used_at: opt(row, "last_used_at"),
            revoked_at: opt(row, "revoked_at"),
            created_at: row.try_get("created_at")?,
        })
    }

    /// Whether the token works at `now`: not revoked and not expired.
    #[must_use]
    pub fn usable_at(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|expires| expires > now)
    }

    /// The JSON the console shows. Never includes the secret.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "prefix": self.prefix,
            "source": self.source.as_str(),
            "client_id": self.client_id,
            "user_id": self.user_id,
            "user_type": self.user_type,
            "scope": self.scope.to_json(),
            "expires_at": iso_opt(self.expires_at.or(self.refresh_expires_at)),
            "last_used_at": iso_opt(self.last_used_at),
            "revoked_at": iso_opt(self.revoked_at),
            "created_at": iso(self.created_at),
        })
    }
}

/// What to issue.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NewToken {
    /// The owner's id.
    pub user_id: String,
    /// The owner's morph type.
    pub user_type: String,
    /// The name.
    pub name: String,
    /// The scope.
    pub scope: Scope,
    /// Where it comes from.
    pub source: TokenSource,
    /// The OAuth client.
    pub client_id: Option<String>,
    /// The endpoint it is bound to.
    pub resource: Option<String>,
    /// When the access token expires.
    pub expires_at: Option<i64>,
    /// Issue a refresh token expiring at this time (`Some(None)` never expires).
    pub refresh_expires_at: Option<Option<i64>>,
}

impl NewToken {
    /// A manual token.
    pub fn manual(
        user_id: impl Into<String>,
        user_type: impl Into<String>,
        name: impl Into<String>,
        scope: Scope,
        expires_at: Option<i64>,
    ) -> Self {
        Self {
            user_id: user_id.into(),
            user_type: user_type.into(),
            name: name.into(),
            scope,
            source: TokenSource::Manual,
            client_id: None,
            resource: None,
            expires_at,
            refresh_expires_at: None,
        }
    }
}

/// A token just issued: the only time its secret is known.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IssuedToken {
    /// The stored record.
    pub record: TokenRecord,
    /// The plain access token.
    pub plain: String,
    /// The plain refresh token, for OAuth.
    pub refresh: Option<String>,
}

/// The outcome of presenting a refresh token.
#[derive(Debug)]
#[non_exhaustive]
pub enum Refreshed {
    /// New access and refresh tokens.
    Rotated(Box<IssuedToken>),
    /// An already rotated refresh token was presented again; the token was revoked.
    ReuseDetected,
    /// Unknown, expired or revoked.
    Invalid,
}

/// Reads and writes `mcp_tokens`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenStore;

fn new_secret() -> String {
    format!("mcp_{}", crypto::random_token(32))
}

impl TokenStore {
    /// Issue a token in the current tenant.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn issue(new: NewToken) -> laravel::Result<IssuedToken> {
        let tenant = crate::tenant::current();
        let plain = new_secret();
        let hash = crypto::sha256_hex(plain.as_bytes());
        let prefix: String = plain.chars().take(12).collect();
        let scope = serde_json::to_string(&new.scope)?;
        let source = new.source.as_str();
        let created = now();
        let refresh = new.refresh_expires_at.map(|_| new_secret());
        let refresh_hash = refresh
            .as_ref()
            .map(|refresh| crypto::sha256_hex(refresh.as_bytes()));
        let refresh_expires = new.refresh_expires_at.flatten();
        let (user_id, user_type, name, client_id, resource, expires_at) = (
            &new.user_id,
            &new.user_type,
            &new.name,
            &new.client_id,
            &new.resource,
            new.expires_at,
        );
        db::query!(crate::db::CENTRAL, "INSERT INTO mcp_tokens (tenant_id, user_id, user_type, name, prefix, token_hash, scope, source, client_id, resource, refresh_hash, refresh_expires_at, expires_at, created_at)
             VALUES ({tenant}, {user_id}, {user_type}, {name}, {prefix}, {hash}, {scope}, {source}, {client_id}, {resource}, {refresh_hash}, {refresh_expires}, {expires_at}, {created})"
        )
        .insert()
        .await?;
        let record = Self::find_by_hash(&hash)
            .await?
            .ok_or_else(|| laravel::Error::msg("the token just issued can't be read back"))?;
        Ok(IssuedToken {
            record,
            plain,
            refresh,
        })
    }

    async fn find_by_hash(hash: &str) -> laravel::Result<Option<TokenRecord>> {
        db::query!(
            crate::db::CENTRAL,
            "SELECT * FROM mcp_tokens WHERE token_hash = {hash}"
        )
        .select_one()
        .await?
        .map(|row| TokenRecord::from_row(&row))
        .transpose()
    }

    /// Find a token by its plain value, in any tenant (the caller compares the tenant).
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn find_by_plain(plain: &str) -> laravel::Result<Option<TokenRecord>> {
        if !plain.starts_with("mcp_") {
            return Ok(None);
        }
        Self::find_by_hash(&crypto::sha256_hex(plain.as_bytes())).await
    }

    /// Find a token of the current tenant by id.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn find(id: i64) -> laravel::Result<Option<TokenRecord>> {
        let tenant = crate::tenant::current();
        db::query!(
            crate::db::CENTRAL,
            "SELECT * FROM mcp_tokens WHERE id = {id} AND tenant_id = {tenant}"
        )
        .select_one()
        .await?
        .map(|row| TokenRecord::from_row(&row))
        .transpose()
    }

    /// Tokens of the current tenant, newest first: one user's, or everyone's for `None`.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn list(user_id: Option<&str>) -> laravel::Result<Vec<TokenRecord>> {
        Self::list_of(crate::tenant::current(), user_id).await
    }

    /// Tokens of `scope`'s owner (the central application's for [`Scope::Central`], a tenant's for
    /// [`Scope::Tenant`], the current owner's for [`Scope::Current`]), read where they live.
    /// For a platform console listing a tenant's tokens.
    ///
    /// [`Scope::Central`]: crate::scope::Scope::Central
    /// [`Scope::Tenant`]: crate::scope::Scope::Tenant
    /// [`Scope::Current`]: crate::scope::Scope::Current
    ///
    /// # Errors
    ///
    /// Fails for an unknown tenant, or when the database fails.
    pub async fn list_in(
        scope: &crate::scope::Scope,
        user_id: Option<&str>,
    ) -> laravel::Result<Vec<TokenRecord>> {
        let tenant = scope.owner().key().to_owned();
        let user_id = user_id.map(str::to_owned);
        scope
            .run(async move { Self::list_of(tenant, user_id.as_deref()).await })
            .await?
    }

    /// Revoke a token of `scope`'s owner. Returns whether it was live.
    ///
    /// # Errors
    ///
    /// Fails for an unknown tenant, or when the database fails.
    pub async fn revoke_in(scope: &crate::scope::Scope, id: i64) -> laravel::Result<bool> {
        let tenant = scope.owner().key().to_owned();
        scope
            .run(async move { Self::revoke_of(&tenant, id).await })
            .await?
    }

    async fn list_of(tenant: String, user_id: Option<&str>) -> laravel::Result<Vec<TokenRecord>> {
        let rows = match user_id {
            Some(user_id) => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_tokens WHERE tenant_id = {tenant} AND user_id = {user_id} ORDER BY id DESC")
                    .select()
                    .await?
            }
            None => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_tokens WHERE tenant_id = {tenant} ORDER BY id DESC")
                    .select()
                    .await?
            }
        };
        rows.iter().map(TokenRecord::from_row).collect()
    }

    /// Revoke a token. Returns whether it was live.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn revoke(id: i64) -> laravel::Result<bool> {
        Self::revoke_of(&crate::tenant::current(), id).await
    }

    async fn revoke_of(tenant: &str, id: i64) -> laravel::Result<bool> {
        let at = now();
        let changed = db::query!(crate::db::CENTRAL, "UPDATE mcp_tokens SET revoked_at = {at} WHERE id = {id} AND tenant_id = {tenant} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        Ok(changed > 0)
    }

    /// Record that a token was used.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn touch(id: i64) -> laravel::Result<()> {
        let at = now();
        db::query!(
            crate::db::CENTRAL,
            "UPDATE mcp_tokens SET last_used_at = {at} WHERE id = {id}"
        )
        .update()
        .await?;
        Ok(())
    }

    /// Exchange a refresh token for a new access and refresh token (rotation). Presenting an old
    /// refresh token again revokes the token: someone else holds a copy.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn refresh(plain: &str, access_ttl: i64) -> laravel::Result<Refreshed> {
        let hash = crypto::sha256_hex(plain.as_bytes());
        let tenant = crate::tenant::current();
        let at = now();
        if let Some(row) = db::query!(crate::db::CENTRAL, "SELECT id FROM mcp_tokens WHERE previous_refresh_hash = {hash} AND tenant_id = {tenant}"
        )
        .select_one()
        .await?
        {
            let id: i64 = row.try_get("id")?;
            db::query!(crate::db::CENTRAL, "UPDATE mcp_tokens SET revoked_at = {at} WHERE id = {id} AND revoked_at IS NULL")
                .update()
                .await?;
            return Ok(Refreshed::ReuseDetected);
        }
        let Some(row) = db::query!(
            crate::db::CENTRAL,
            "SELECT * FROM mcp_tokens WHERE refresh_hash = {hash} AND tenant_id = {tenant}"
        )
        .select_one()
        .await?
        else {
            return Ok(Refreshed::Invalid);
        };
        let record = TokenRecord::from_row(&row)?;
        if record.revoked_at.is_some()
            || record
                .refresh_expires_at
                .is_some_and(|expires| expires <= at)
        {
            return Ok(Refreshed::Invalid);
        }
        let access = new_secret();
        let refresh = new_secret();
        let access_hash = crypto::sha256_hex(access.as_bytes());
        let refresh_hash = crypto::sha256_hex(refresh.as_bytes());
        let mut expires = at + access_ttl;
        if let Some(limit) = record.refresh_expires_at {
            expires = expires.min(limit);
        }
        let prefix: String = access.chars().take(12).collect();
        let id = record.id;
        // Only the request that still sees the presented hash wins the rotation.
        let changed = db::query!(crate::db::CENTRAL, "UPDATE mcp_tokens SET token_hash = {access_hash}, prefix = {prefix}, refresh_hash = {refresh_hash}, previous_refresh_hash = {hash}, expires_at = {expires}
             WHERE id = {id} AND refresh_hash = {hash} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        if changed != 1 {
            return Ok(Refreshed::Invalid);
        }
        let record = Self::find_by_hash(&access_hash)
            .await?
            .ok_or_else(|| laravel::Error::msg("the rotated token can't be read back"))?;
        Ok(Refreshed::Rotated(Box::new(IssuedToken {
            record,
            plain: access,
            refresh: Some(refresh),
        })))
    }

    /// Revoke the token holding this access or refresh token (RFC 7009). Unknown tokens are
    /// ignored.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn revoke_plain(plain: &str) -> laravel::Result<()> {
        let hash = crypto::sha256_hex(plain.as_bytes());
        let at = now();
        db::query!(crate::db::CENTRAL, "UPDATE mcp_tokens SET revoked_at = {at} WHERE (token_hash = {hash} OR refresh_hash = {hash}) AND revoked_at IS NULL"
        )
        .update()
        .await?;
        Ok(())
    }
}
