# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The README says what happens when spatie's provider isn't registered: permission checks return
  an error (fail closed), not a refusal.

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

[0.1.2]: https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/releases/tag/v0.1.2
[0.1.1]: https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/releases/tag/v0.1.1
[0.1.0]: https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/releases/tag/v0.1.0
