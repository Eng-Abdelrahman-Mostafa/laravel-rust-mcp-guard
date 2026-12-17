# laravel-rust-mcp-guard: design

This document explains how the crate meets `docs/REQUIREMENTS.md`. Requirement ids are in
brackets.

## 1. Shape of the crate

```
laravel-rust-mcp-guard/      crate `laravel-rust-mcp-guard`, lib `mcp`
  macros/                    crate `laravel-rust-mcp-guard-macros`: #[mcp::tool]
  database/migrations/       the package's tables
  src/
    lib.rs                   re-exports and the prelude
    config.rs                McpConfig section (env)                         [K3]
    provider.rs              McpServiceProvider<U>                           [A8]
    service.rs               Mcp: the container singleton every route uses
    server.rs                Server: one MCP endpoint and its catalogue      [A5 A7 P22 D2]
    tool.rs resource.rs prompt.rs
                             builders, handler traits, Json<T> output        [A1-A4 P11-P15]
    catalogue.rs             sorted tools, groups, toolsets, search, cursors [P9 A5 A6 A7]
    context.rs               ToolContext: user, progress, cancel, elicit     [A9 P16 P17 P20]
    protocol/                JSON-RPC and MCP types, versions, headers       [P1-P8]
    dispatch.rs              one request in, one result out                  [P4-P21 T3 L1 L5]
    endpoint.rs              the axum handlers: POST, GET, DELETE, SSE       [P1-P3 P16-P18]
    meta_tools.rs            list_available_tools, call_tool, get_tool_result,
                             get_approval_status, request_upload             [A6 D5 F3]
    auth/                    McpUser, tokens, scopes, bearer resolution,
                             PermissionGate (+ spatie impl)                  [T1-T9]
    oauth.rs                 metadata, registration, CIMD, authorize,
                             token, revoke                                   [O1-O12]
    approval/                policy, store, inbox, executor, routes, the
                             tasks mapping                                   [D1-D10 P21]
    notify.rs                the `mcp_inbox` notification channel            [D4]
    files/                   FileInput, FileOutput, sniffing, SSRF fetcher,
                             scanner hook, signed downloads, paths            [F1-F8]
    audit/                   redactor, recorder, connections                  [L1-L3 L6]
    limit.rs                 per-token per-call rate limits                   [L5]
    admin.rs                 admin JSON API                                   [M1-M5]
    commands.rs              mcp:prune                                        [L7]
    tenant.rs                tenant id and scoping (feature `tenancy`)        [L8 F8]
    db.rs                    epoch time, the CENTRAL connection selector
    crypto.rs                HMAC signing, sealed payloads (MRTR request
                             state, cursors, download links), hashing        [P19 P9 F6]
```

## 2. Requests through the endpoint

`endpoint::post` is mounted at the server's path without a middleware group (no session, no
CSRF, no cookies), next to `GET` (405), `DELETE` (legacy sessions) and an `OPTIONS` preflight.
`McpServiceProvider::middleware(..)` wraps these open routes (the endpoint, the well-known
metadata, the OAuth token/registration/revocation endpoints and the signed file routes) in the
application's middleware, typically `InitializeTenancy`; `console_middleware(..)` does the same for
the session routes in the `web` group (consent page, approvals, inbox, tokens, admin API).

1. **Origin** [P2]: compare to the request's own origin and `allowed_origins`; 403 otherwise.
2. **Accept** [P3]: both media types or 406.
3. **Parse**: one JSON object; an array is `-32600`.
4. **Era** [P4 P8]: a `MCP-Protocol-Version` header naming a modern revision selects the stateless
   rules; `initialize` selects the legacy handshake; anything else needs a legacy session.
5. **Bearer** [T5 T7 T8 O8]: hash the token, load it, check expiry, revocation, audience
   (`resource`) and tenant, load the user through `McpUser::find_for_mcp`, refuse inactive users.
   Failure is 401 with `WWW-Authenticate` pointing at the protected-resource metadata.
6. **Dispatch** (`dispatch.rs`) produces either a single JSON-RPC message or, when the call should
   stream progress [P16], an SSE stream of progress notifications followed by the response.
   Notifications and responses from the client return 202.

The modern era validates `_meta`, the `Mcp-Method` and `Mcp-Name` headers, and the version list,
and stamps every result with `resultType`, `serverInfo` and (for lists and reads) `ttlMs` plus
`cacheScope: "private"` [P5 P6]. The legacy era stores a connection row with a random session id,
bound to the token [P8]; `DELETE` ends it.

## 3. Tools and the catalogue

A `Tool` is plain data plus an `Arc<dyn ToolHandler>`. `Tool::new(name).handle(f)` takes a closure
`(ToolContext, A) -> Future<Output = Result<R, ToolError>>`, where `A: DeserializeOwned +
JsonSchema` gives the input schema and `R: IntoToolResult` gives the result; `Json<T>` with
`T: Serialize + JsonSchema` adds `outputSchema` and `structuredContent` plus the JSON text [P11].
`#[mcp::tool]` generates a function returning that builder and submits it to `inventory` under a
server name, so `Server::new("default").discover()` picks it up [A1]. Schemas come from
`schemars` 1.x (draft 2020-12); a tool without arguments gets
`{"type":"object","additionalProperties":false}`.

Groups, access and categories are explicit or derived (§A4); hints are explicit or derived from
access and name (port of `McpToolAnnotations`) [P12]. The `Catalogue` sorts tools by name once,
indexes groups and toolsets and precomputes the search text [A7]. Cursors are base64 of the
offset plus an HMAC so a forged cursor is `-32602` [P9].

## 4. Who may call what

`Principal` is the result of bearer resolution: user id, user type, display name, token id and
name, scope, tenant, OAuth client id. A tool is allowed when [T3]:

1. the token's scope covers it: `full`, or every permission the tool requires is in the scope, or
   the scope holds `group:<group>:rw` (or `:ro` for a read tool); and
2. the `PermissionGate` says the user holds every required permission now.

`PermissionGate` is a trait; the `permission` feature provides `SpatieGate`, which builds a
`spatie_permission::Subject` from the user's morph type and id (and an optional team resolver) and
calls `check_permission_to` [T4]. With no gate, a tool that requires permissions is refused.
Issuance checks every requested permission with the same gate [T2]. Lists filter with the same
two checks, so `tools/list`, `resources/list`, `prompts/list` and `list_available_tools` agree with
`tools/call` [T3 A6].

The approval and admin routes authenticate with `laravel::auth::Auth<U>` in the `web` group (or
the middleware the application chooses), never with the MCP bearer [T9].

## 5. Dangerous actions

`ApprovalPolicy` decides per call [D1]. In `approval` mode `dispatch` does not call the handler:
it canonicalizes the arguments (sorted keys), encrypts them with `laravel::crypt`, hashes them,
redacts a display copy, and inserts an `mcp_approvals` row with an HMAC over
`id|user|token|tool|hash|expires` [D3]. `approval::notify` writes an `mcp_notifications` row,
broadcasts `mcp.approval.requested` on the private channel `mcp.approvals.{user}`, and calls the application's
`ApprovalNotifier` [D4]. The package also exposes `mcp::notify::Inbox` (channel name
`mcp_inbox`), a framework notification channel that writes the same table, for `#[via(Inbox)]` in
application notifications.

The client's answer [D5]:

| Client declared | Answer |
| --- | --- |
| `extensions["io.modelcontextprotocol/tasks"]` | `CreateTaskResult` with `taskId` = approval id, `status: "working"` |
| modern + `elicitation.url` | `input_required` with a URL elicitation to the approval page and a sealed `requestState` |
| otherwise | `CallToolResult` with `structuredContent.status = "pending_approval"`, `approval_id`, `approval_url`, `expires_at`; the text tells the model to call `get_approval_status` |

`POST /mcp/approvals/{id}/approve` (session user = approval owner) sets `approved`, then the
executor claims it with `UPDATE mcp_approvals SET status='executing', claimed_at=? WHERE id=? AND
status='approved'` (one winner) [D7]. It verifies the HMAC, decrypts and re-hashes the arguments,
re-checks the token and permissions, enters the tenant, runs the handler with a context that says
`approved`, stores the redacted result and the full result (encrypted), and audits [D10]. Expiry is
checked in PHP-style application time (epoch seconds), never with SQL `NOW()` [D8].

`tasks/get` maps the row: pending/approved/executing → `working`; executed → `completed` with the
stored result; rejected → `completed` with an error result; expired → `failed` with a JSON-RPC
error; cancelled → `cancelled` [P21 D9]. `tasks/cancel` cancels a pending approval and returns
the task.

`confirm_flag` mode injects a `confirm` boolean into the input schema of every tool the policy
covers and refuses a call without `confirm: true`, telling the model to describe the effect and ask
the user first [D2]. `off` runs everything directly.

## 6. Files

`FileInput` deserializes from `{ "base64": .., "filename": .., "mime_type": .. }`,
`{ "url": .. }` or `{ "upload_id": .. }`. `ctx.files().receive(&input, &FileRules)` returns verified
bytes: size limits (base64 length first) [F1], `infer`-based sniffing against the allow-list with
SVG/HTML refused unless allowed [F2], the SSRF-safe fetcher for URLs [F4], the scanner hook [F5].
`request_upload` creates an `mcp_uploads` row and returns a signed
`PUT /mcp/files/upload/{id}?expires=..&signature=..` URL; the route checks the signature, expiry,
the row's tenant, size (`LimitBody` plus the row's own limit) and MIME type, stores the bytes and
marks the row `uploaded` with a conditional update, so a URL is good for one upload. A tool
consumes an upload once (`uploaded` → `used`), only for the user who asked for it, and only
before it expires [F3]. `inline_or_link` produces inline content under `inline_max_bytes` or a
`resource_link` to `GET /mcp/files/download?token=..`, where the token is a sealed payload (path,
disk, tenant, filename, MIME, expiry); the route answers 410 after expiry, 404 on another tenant's
domain or for a path outside the tenant's folder, and streams the file with `no-store`,
`nosniff` and a sandbox CSP [F6]. `files::clean_path` and `files::clean_filename` normalize every
path and name [F7], and the tenant prefix `tenants/{id}/` is applied under `tenancy` [F8].

The fetcher resolves the host with `tokio::net::lookup_host`, refuses any non-public address,
and pins `reqwest` to the checked address with `resolve()`, with redirects off and a streamed body
capped at the limit.

## 7. Audit, limits, tenancy

`audit::Recorder` inserts `mcp_tool_calls` rows and upserts `mcp_connections`. Writes are
best-effort: a failure is logged with `tracing::error!` and never fails the call. The redactor is a
port of `ArgumentRedactor` [L2]. Errors become `ToolError::Internal` with a reference id; only the
reference and a safe message are stored or returned [L3]. The size cap measures the serialized
result and replaces it with a tool error [L4].

Rate limits use `laravel::rate_limit::attempt` with keys `mcp:token:{tenant}:{token}` and
`mcp:tool:{tenant}:{token}:{tool}`, and a per-IP key for requests without a valid token; the meta
tools count their inner call [L5].

Every table has a `tenant_id` column that is `''` in central context (and always without the
`tenancy` feature); `tenant::current()` reads `tenancy::current_id()` and every query adds
`tenant_id = ?`. Every query goes through `db::CENTRAL`, whose connection depends on
`McpConfig::storage`:

- `Storage::Central` (default): the `Tenancy` service's central connection. Its name is recorded
  per application at boot from `Tenancy::central_connection()`, so `TenancyBuilder::central_connection`
  and `TENANCY_CENTRAL_CONNECTION` agree (reading `TenancyConfig` alone missed the builder's). The
  tables keep working under database-per-tenant isolation after a bootstrapper switched the default.
- `Storage::Scoped`: the current scope's default connection, so a tenant's rows land in its own
  database and the central application's centrally. Cross-owner work enters the owner first
  (`scope::Scope::run`, `tenant::within`); the connection is chosen when a query is built, so it
  is built inside the scope's future.

The `tenant_id` filter stays in both modes, so a shared database (or a misrouted query) never mixes
owners. Tokens store their tenant; a mismatch is 401. The executor re-enters the tenant with
`tenancy::run` [L8].

`scope::Scope` (`Current`, `Central`, `Tenant(id)`) and `Owner`, and the layered settings in
`overrides` (`SettingsProvider`: static, environment, tenant data, a spatie settings table, cached),
are the same core as the other packages of the family. `McpSettings` is resolved per request from
`McpConfig` plus the providers' values for the request's owner; `Call` carries it, and dispatch
consults its `approval_always`/`approval_never` rules before the server's `ApprovalPolicy`
(`ApprovalRule::Always` tools can't be exempted). `Server::scope` narrows which owner a server
answers; `tenant_only`/`central_only` remain. `mcp:prune` lists owners (the tenancy store in
scoped storage, the distinct `tenant_id`s otherwise) and prunes each where its rows live.

## 8. Tables

All times are epoch seconds (`big_integer`), so comparisons are identical on every driver and
don't depend on the database session's time zone. JSON is stored as text.

| Table | Purpose |
| --- | --- |
| `mcp_tokens` | tokens: hash, prefix, name, user, scope, source (`manual`/`oauth`), client, resource, tenant, expiry, revoked, last used, refresh hash and family |
| `mcp_oauth_clients` | registered and CIMD clients |
| `mcp_oauth_codes` | authorization codes (hash, client, redirect, challenge, resource, scope, user, expiry, used) |
| `mcp_connections` | connections and legacy sessions |
| `mcp_tool_calls` | audit log |
| `mcp_approvals` | pending and decided approvals |
| `mcp_notifications` | the in-app inbox |
| `mcp_uploads` | presigned uploads |
| `mcp_used_states` | single-use sealed request states |

## 9. Tests

Integration tests run a real application on SQLite (`tests/common`), with the
`spatie-laravel-permission` tables when the `permission` feature is on and the tenancy provider in
the `tenancy` tests (domain identification, isolation `none`). `tests/postgres.rs` runs the
package's SQL end to end on every available backend: SQLite, and PostgreSQL at
`MCP_TEST_POSTGRES_URL` (or the local server as the current user); it skips PostgreSQL when it
isn't reachable, and `MCP_TEST_STRICT=1` turns a skip into a failure for CI.

`tests/scopes.rs` runs every layout on every backend: one shared database and a database per
tenant (provisioned with `tenancy::testing`), each with central and scoped storage. It checks
where rows physically land (a scoped tenant's token is absent centrally and present in its
database; with central storage the tenant database has no MCP tables), a central and a tenant
server side by side, `join!` across owners and `tenancy::spawn`, and per-tenant approval rules,
lifetimes and rate limits on the request path. `tests/overrides_db.rs` covers the settings table,
and `tests/central_connection.rs` (its own binary) the builder's central connection.
