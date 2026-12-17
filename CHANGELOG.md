# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-17

### Changed

- **Requires `laravel-rust` 0.4** (was 0.3). With the optional features it needs
  `spatie-laravel-permission` 0.1.6 (was 0.1.5) and `laravel-rust-tenants` 0.5 (was 0.4). Cargo
  can't build one application against two `laravel-rust` versions, so this is a breaking release:
  applications that stay on `laravel-rust` 0.3 keep `laravel-rust-mcp-guard` 0.1. The crate's own
  API, tables and `laravel-rust-mcp-guard-macros` (0.1.0) are unchanged.
- The `permission` feature no longer needs a `cargo update --precise` step: a new lockfile resolves
  `spatie-laravel-permission` and `spatie-laravel-package-tools` to `laravel-rust` 0.4.

### Upgrading from 0.1

1. In `Cargo.toml`, set `laravel-rust = "0.4"` and
   `mcp = { package = "laravel-rust-mcp-guard", version = "0.2", ... }` (and
   `laravel-rust-tenants = "0.5"` if you name it directly).
2. With the `permission` feature, run `cargo update spatie-laravel-permission
   spatie-laravel-package-tools` once. Without it, the spatie crates can stay locked to
   `laravel-rust` 0.3 and the build fails with two copies of the framework.
3. Work through the [Laravel Rust 0.4 upgrade guide](https://github.com/laravel/rust-framework/blob/v0.4.0/docs/upgrade.md#v0-4-0)
   for your own code. No migration is needed for this crate's tables.

## [0.1.3] - 2026-12-17

### Added

- `mcp::scope::Scope` (`Current`, `Central`, `Tenant(id)`) with `Scope::run`, and `mcp::Owner`.
  `mcp::Scope` at the crate root is unchanged: it is still a token's capability scope.
- `MCP_STORAGE=central|scoped` (`McpConfig::storage`, `mcp::Storage`). `scoped` keeps a tenant's
  rows in its own database under database-per-tenant isolation; `central` (default) is the
  existing behaviour.
- `mcp::migrations::{all, central, tenant, settings_table}`.
- `Server::scope(..)`: a server for the central application, the current owner, or one tenant.
  `tenant_only()` and `central_only()` keep working.
- Per-owner settings: `McpServiceProvider::settings(provider)`, `McpSettings::resolve(&scope)`,
  and the providers in `mcp::overrides` (`StaticSettings`, `EnvSettings`, `TenantDataSettings`,
  `DatabaseSettings` for a `spatie/laravel-settings` table, `CachedSettings`). Owners may override
  the approval lifetime, who decides others' approvals, rate limits, token and OAuth lifetimes and
  retention, and add approval rules (`approval_always`, `approval_never`). Requests use their
  owner's values.
- `TokenStore::list_in(&scope, ..)` and `TokenStore::revoke_in(&scope, ..)` for platform consoles.
- `mcp:prune --scope central|tenant:<id>|all`; `commands::prune_owner`, `commands::prune_all`,
  `commands::owners`. Each owner is pruned with its own retention, and a failing owner no longer
  stops the others.

### Fixed

- The package's tables now follow the `Tenancy` service's central connection, so a name set with
  `TenancyBuilder::central_connection(..)` is honoured (only `TENANCY_CENTRAL_CONNECTION` was).

### Changed

- The README says what happens when spatie's provider isn't registered: permission checks return
  an error (fail closed), not a refusal.

### Upgrading

- Nothing changes unless you opt in: storage stays `central`, and no per-owner settings are read
  until you call `.settings(..)`.
- Switching an existing installation to `MCP_STORAGE=scoped` with a database per tenant doesn't
  move rows: add `mcp::migrations::tenant()` to the tenant migrations and run them; tenants'
  existing tokens, audit rows and approvals stay in the central database (unused), so users
  reconnect once.
- `mcp:prune` now prunes every owner with its own retention; pass `--scope` to prune one.

## [0.1.2] - 2026-12-17

### Added

- `mcp::spatie_permission` (feature `permission`): the exact `spatie-laravel-permission` the gate
  is built with, so an application registers its provider and roles with matching types. The
  README now says that `.spatie(..)` needs spatie's provider and tables.

### Changed

- The test suite runs on MySQL too: the cross-backend flow covers SQLite, PostgreSQL and MySQL
  (`MCP_TEST_MYSQL_URL`), and `MCP_TEST_BACKEND=postgres|mysql` runs every other test on that
  database instead of SQLite. CI runs the whole suite on all three, including the `permission`
  and `tenancy` features.
- Every Rust example in the README is compiled as a doctest. The notifier example no longer calls
  helpers it never defined, and the attribute-macro example has bodies that compile.
- The README explains the one-time `cargo update -p laravel-rust@0.4.0 --precise 0.3.0` a new
  application needs with the `permission` feature: `spatie-laravel-permission` accepts any
  `laravel-rust` below 1.0, so cargo otherwise also resolves the framework's 0.4 next to the 0.3
  this crate uses, and the build fails.

## [0.1.1] - 2026-12-17

### Changed

- Documentation only: a cover image and a Support section at the top of the README, and Gumroad
  links on the repository's Sponsor button.

## [0.1.0] - 2026-12-17

### Added

- Streamable HTTP endpoint for MCP `2026-07-28` (stateless, `_meta` per request, `Mcp-Method` and
  `Mcp-Name` header checks, `server/discover`, `resultType`, cache hints) and the session-based
  revisions `2025-11-25`, `2025-06-18` and `2025-03-26`, with Origin and Accept validation, JSON or
  SSE responses, progress, cancellation (stream close and `notifications/cancelled`),
  `subscriptions/listen`, completion, multi round-trip requests with sealed single-use state, form
  and URL elicitation, and the `io.modelcontextprotocol/tasks` extension.
- `#[mcp::tool]` attribute macro and the `Tool` builder, with input and output schemas from
  `schemars`, derived access levels and hints, groups, toolsets, categories and per-tool rate
  limits; `Resource` (static and RFC 6570 templates) and `Prompt` builders with completion.
- `McpServiceProvider`: one line mounts the servers, migrations, routes, the `mcp:prune` command
  and its daily schedule; middleware hooks for the open and session routes.
- Built-in tools: `list_available_tools`, `call_tool`, `get_tool_result`, `get_approval_status`,
  `request_upload`, `whoami`.
- Personal access tokens bound to the issuing user's permissions (full or narrowed scopes,
  checked again on every call), with expiry limits and revocation.
- OAuth 2.1 authorization server: protected resource and authorization server metadata, client ID
  metadata documents, dynamic client registration, consent page, PKCE S256, resource binding,
  single-use codes, refresh-token rotation with reuse detection, revocation, `iss` on redirects,
  and the user re-checked at every exchange.
- `permission` feature: `SpatieGate` over `spatie-laravel-permission` 0.1.5.
- Dangerous-action approval: approval policy by category, hints or predicate; encrypted, hashed and
  signed pending approvals; in-app inbox row, private broadcast and an application notifier;
  approve and reject endpoints and a built-in page; execution exactly once on the server after
  re-checking the token, the permissions and the tenant; expiry (410) audited as `expired`;
  `confirm_flag` and `off` modes.
- `mcp::notify::Inbox` notification channel for the application's own inbox messages.
- Files: `FileInput` from base64, data URIs, URLs (SSRF-safe fetcher pinned to a public address,
  standard ports only) and presigned uploads; size limits before decoding; MIME sniffing against an
  allow-list; a virus-scan hook; `FileOutput` inline or as a signed short-lived streaming link;
  path normalization; per-tenant folders.
- Audit log of every call including refusals, with redaction (extendable with `MCP_REDACT_KEYS`),
  safe error references and a result size cap; connection tracking; per-token, per-tool and
  per-IP rate limits.
- Admin API: tokens, catalogue, connections, activity with validated filters, one call, summary;
  approvals and inbox endpoints.
- `tenancy` feature with `laravel-rust-tenants` 0.4: tenant-scoped rows on the central connection,
  tenant-bound tokens, approvals and download links.
- `mcp:prune` with `--days` and `--dry-run`.
- Example application `examples/blog`.

[0.1.3]: https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/releases/tag/v0.1.3
[0.1.2]: https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/releases/tag/v0.1.2
[0.1.1]: https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/releases/tag/v0.1.1
[0.1.0]: https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/releases/tag/v0.1.0
