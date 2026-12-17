# laravel-rust-mcp-guard: requirements

This document lists what `laravel-rust-mcp-guard` must do. Each requirement has an id (`P1`, `T3`, ...)
and must ship with at least one test. `docs/DESIGN.md` maps every requirement to the module that
implements it, and the CHANGELOG lists the test files.

The requirements come from three sources:

1. What a large, multi-tenant Laravel application needs when it opens its admin panel to MCP
   clients: hundreds of tools over the same services the panel uses, a console where admins
   manage tokens and watch activity, and the mistakes such integrations commonly make. The
   mistakes are listed in section 1.3 as pitfalls, and avoiding each one is a requirement of its
   own.
2. The MCP specification, revision **2026-07-28** (the latest released revision, checked on
   modelcontextprotocol.io on 2026-12-17), plus the revisions real connectors still speak today
   (2025-11-25, 2025-06-18, 2025-03-26).
3. The PHP packages this crate stands in for: `laravel/mcp`, Laravel Sanctum (personal access
   tokens), Laravel Passport (OAuth 2 server) and `spatie/laravel-permission`.

## 1. What an application needs

### 1.1 Server side

| Area | What the application needs |
| --- | --- |
| Servers | More than one server, each with its own path and auth guard: for example one for the admins of a tenant (hundreds of tools in a few dozen groups) and one for the platform's own staff. |
| Call chokepoint | Every `tools/call` passes one place: scope check, audit row, discovery unwrapping, error shaping, result size cap, automatic `structuredContent`. |
| Capability scopes | A token carries per-group read or read-write capabilities. A tool belongs to a group; `list_*` and `get_*` tools are reads, every other tool is a write; read-write implies read. `tools/list` shows only what the token may call. |
| Behaviour hints | Hints derived from the tool name (destructive verbs, idempotent verbs, open-world words). An explicit attribute wins. |
| Toolsets | `?toolset=core` or `X-MCP-Toolset: core` lists only core tools plus the discovery tools, for clients that struggle with long lists. Every tool stays callable. |
| Discovery tools | `list_available_tools` (groups, search, full definitions), `call_tool` (any tool), `get_tool_result` (read tools only), for clients that only call listed tools. |
| Audit | One row per call (status ok/error/denied, redacted arguments and result, duration, token, actor, client, IP) and one row per connection (call counter, last tool). Redaction by key name, with caps on string length, list length and depth. |
| OAuth 2.1 | Protected-resource and authorization-server metadata, dynamic client registration, authorize with consent and an optional narrowed scope, token exchange with PKCE S256 and the `resource` parameter. |
| Endpoint protection | Origin check; MCP tokens only work on MCP routes and browser session tokens don't work there; rate limits per token and per IP. |
| Console API | Tokens (list, create with scope and expiry, revoke), connections (with an "active" window), activity (filters, detail with payload, summary statistics). |
| Dangerous actions | Actions that delete, move money, act in bulk, message people or change access must not run on the model's say-so alone. |
| Files | Upload by base64 (size cap, MIME sniffing, SVG refused) or by source URL through an SSRF-safe downloader (public IPs only, pinned resolution, no redirects, timeouts). |
| Downloads | A tool that writes a file (an export, a report) returns a short-lived link to it. |
| Retention | A prune command with retention days and a dry run. |
| Rules for tool authors | A tool authorizes like the panel, validates like the panel's request, calls the same service and returns a concise projection; updates are partial; high-impact actions need a human decision; every argument has a description; secrets are never returned. |

### 1.2 Admin console

The admin console (a single-page app) manages MCP access from a settings page.

| Screen | What it needs from the backend |
| --- | --- |
| Connect | The MCP URL; the token list split into OAuth "connected apps" and manual tokens. |
| Create token | A catalogue of groups with read and write tool counts; create with name, expiry (30/90/365 days or never) and scope; the plain token shown once. |
| Connected apps | Disconnect an OAuth app (same revoke endpoint). |
| Connections | Client, token, user, IP, call count, last tool, active flag, filters and pagination. |
| Activity | Calls with filters, a detail view with redacted arguments and result, and summary counters (total, denied, errors, active connections, top tools). |

Single-page consoles often hard-navigate to an error page on a 403, so they hide what the user may
not open. Every admin endpoint therefore needs a clear permission, and the catalogue must say what
the caller may do.

### 1.3 Pitfalls to avoid

| # | Pitfall |
| --- | --- |
| W1 | A token with no capabilities, or a "limited" token whose groups are all unknown, ends up unrestricted. |
| W2 | A banned or demoted user keeps MCP access because the token check looks only at expiry. |
| W3 | Admins can't revoke a colleague's token. |
| W4 | Dangerous actions rely on the model setting a `confirm` argument: no human in the loop, no record of the request, and tools that forget the flag run unguarded. |
| W5 | Resources and prompts are not governed by scopes. |
| W6 | A result size cap that truncates text turns a JSON result into invalid JSON, or is skipped for structured or streamed results. |
| W7 | Raw exception text (SQL with values, file paths) ends up in the audit log. |
| W8 | The rate limit counts HTTP requests, not tool calls, so `call_tool` fan-out and batches escape it; there are no per-tool budgets. |
| W9 | Download links need no authentication, aren't bound to a host and live long while carrying personal data. |
| W10 | A downloader reads the whole body before checking the size. |
| W11 | Uploads are never scanned for viruses. |
| W12 | Discovery tools build every tool object on every call. |
| W13 | Activity filters aren't validated (bad dates give a 500, unknown statuses pass) and `LIKE` filters don't escape `%`/`_`. |
| W14 | The prune command isn't scheduled, OAuth clients are never pruned, there are no refresh tokens so every re-authorization mints another token, and "0 days" means a token that never expires. |
| W15 | The user's status isn't re-checked when an authorization code is exchanged. |
| W16 | Localhost origins are always allowed. |


## 2. Requirements

### 2.1 Protocol (P)

- **P1** Streamable HTTP on one endpoint. `POST` carries one JSON-RPC 2.0 message. A JSON array
  (batch) is refused with `-32600`. `GET` and `DELETE` without a legacy session answer `405`.
- **P2** Origin validation: a present `Origin` that isn't the endpoint's own origin or in the
  configured allow-list gets `403`. Loopback origins are not allowed by default (avoids W16).
- **P3** The `Accept` header must list both `application/json` and `text/event-stream`, otherwise
  `406`. A JSON-RPC notification or response gets `202` with no body.
- **P4** Revision 2026-07-28 (stateless): every request carries
  `_meta["io.modelcontextprotocol/protocolVersion"]` and `clientCapabilities`; a missing one gets
  `-32602` with HTTP 400. An unsupported version gets `-32022` with `data.supported` and
  `data.requested`. The `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers must match
  the body (`Mcp-Name` may use the `=?base64?...?=` form), otherwise `-32020` with HTTP 400.
- **P5** `server/discover` returns `supportedVersions`, `capabilities`, `instructions`, `serverInfo`
  in `_meta`, `ttlMs` and `cacheScope`.
- **P6** Every result carries `resultType`. Every result `_meta` carries
  `io.modelcontextprotocol/serverInfo`. List and read results carry `ttlMs` and
  `cacheScope: "private"` (lists vary by token).
- **P7** Unknown methods get `-32601` with HTTP 404. Unknown tools, prompts and resources get
  `-32602`.
- **P8** Legacy revisions 2025-11-25, 2025-06-18 and 2025-03-26: `initialize` negotiates the
  version, issues an `Mcp-Session-Id` and returns capabilities and instructions; `ping` works;
  later requests must carry the session id (missing: 400, unknown or ended: 404); `DELETE` ends the
  session; the session is bound to the token that opened it. A request without a version header in
  a legacy session is treated as 2025-03-26.
- **P9** `tools/list` returns tools in a stable order, paginated with an opaque cursor; a cursor
  that doesn't decode gets `-32602`.
- **P10** `tools/call` validates arguments against the tool's input; invalid arguments are a tool
  error (`isError: true`) the model can correct, not a protocol error.
- **P11** Structured output: a tool with a typed output declares `outputSchema` and returns
  `structuredContent` plus the same JSON as text.
- **P12** Tool annotations `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` are
  always sent: explicit values win, otherwise they are derived from the access level and the name
  (the usual name-based convention).
- **P13** Resources: `resources/list`, `resources/templates/list` (RFC 6570 level 1 templates),
  `resources/read` with text or blob contents and MIME types.
- **P14** Prompts: `prompts/list`, `prompts/get` with declared arguments; a missing required
  argument gets `-32602`.
- **P15** `completion/complete` for prompt arguments and resource-template variables.
- **P16** Progress: a request with `_meta.progressToken` whose client accepts SSE gets an SSE
  response carrying `notifications/progress` (increasing `progress`, optional `total` and
  `message`) and then the response. SSE responses send `X-Accel-Buffering: no`.
- **P17** Cancellation: closing the SSE stream or the connection cancels the call (the tool sees
  `ctx.is_cancelled()`); in a legacy session `notifications/cancelled` cancels the request with
  that id.
- **P18** `subscriptions/listen` (2026-07-28): acknowledges with
  `notifications/subscriptions/acknowledged` carrying the subscription id and the subset of the
  requested notifications the server will send, then keeps the stream alive with SSE comments. A
  server's catalogue is fixed when the application boots (`listChanged: false`), so the honored
  subset is empty: there is never a `list_changed` to send.
- **P19** Multi round-trip requests: a server may answer `tools/call` with
  `resultType: "input_required"`, `inputRequests` and a `requestState` that is sealed (HMAC with the
  app key), bound to the token and the request (digest of tool name and arguments), expiring and
  single use. Input requests are only sent for capabilities the client declared.
- **P20** Elicitation (form mode with a primitive schema, and URL mode) through P19 for modern
  clients. Form mode is never used for secrets.
- **P21** Tasks extension `io.modelcontextprotocol/tasks`: advertised in capabilities; used only
  when the client declares it; `tasks/get`, `tasks/update`, `tasks/cancel`; a task is visible only
  to the token user that created it.
- **P22** Server instructions and a server description are configurable per server.

### 2.2 Low-friction adoption (A)

- **A1** `#[mcp::tool]` on an async function exposes it as a tool. The doc comment is the
  description; the argument struct gives the input JSON Schema (schemars); a `Json<T>` return gives
  the output schema. The function registers itself (no list to edit).
- **A2** A builder exposes any existing service or closure: `Tool::new(name).description(..)
  .handle(|ctx, args: T| async { .. })`.
- **A3** Resource and prompt builders, governed like tools (permissions, groups).
- **A4** Groups: from the attribute, or from the name (`posts_create` style is not guessed; a tool
  without a group is in `general`). Access level from the name: `list_*`, `get_*`, `search_*`,
  `read_*`, `count_*`, `find_*` are reads, everything else is a write (safe default), unless the
  tool declares it.
- **A5** Toolsets: `?toolset=<name>` or `X-MCP-Toolset` trims `tools/list` to that toolset plus the
  discovery tools; every tool stays callable.
- **A6** Discovery tools `list_available_tools` (groups with counts; search where every word must
  match, name scores 3 and description 1; group filter; full definitions for up to 20 names),
  `call_tool` (any permitted tool) and `get_tool_result` (read tools only). The inner tool is what
  gets scoped, rate-limited, approved and audited.
- **A7** The catalogue is built once per server and shared (avoids W12).
- **A8** One line in the application: `providers.add(mcp::McpServiceProvider::<User>::new())`
  mounts the MCP endpoint, OAuth, approval and admin routes. Several servers (for example
  `central` and `tenant`) can be mounted at different paths.
- **A9** Tools get a context with the calling user, the principal, progress, cancellation,
  elicitation, file helpers and the tenant.

### 2.3 Tokens and permissions (T)

- **T1** Personal access tokens are issued by a logged-in user: a name, an expiry and a scope.
  The plain token is returned once; only its SHA-256 is stored. Tokens have a recognizable prefix.
- **T2** A token's scope is either `full` (the user's own current permissions, never more) or a
  list of permissions and capability groups. Every permission in a scope must be one the user
  holds at issuance (422 otherwise). An empty or all-unknown limited scope is refused (avoids W1).
- **T3** At call time a tool, resource or prompt is allowed only if the user holds every
  permission it requires **now** and the token's scope covers it. Removing a role takes effect on
  the next call. Lists show only what is allowed.
- **T4** The `permission` feature implements the permission check with `spatie-laravel-permission`
  (`check_permission_to`, teams supported). Without the feature an application can plug its own
  check; with none configured, a tool that requires a permission is refused (fail closed).
- **T5** Every request re-loads the token's user and refuses users the application marks
  inactive (avoids W2).
- **T6** Expiry: default 90 days, maximum configurable; "never" only when the configuration allows
  it (avoids W14).
- **T7** Revocation: a user revokes their own tokens; a user with the `mcp.manage` permission (name
  configurable) revokes anyone's (avoids W3). Revoked and expired tokens get 401.
- **T8** A 401 carries `WWW-Authenticate: Bearer resource_metadata="...", scope="mcp"` (plus
  `error="invalid_token"` for a bad token). Scopes are checked per tool, never per request: a call
  outside the token's scope is a tool error naming what is missing, and lists simply leave such
  tools out, so the endpoint never needs a 403 `insufficient_scope`.
- **T9** MCP tokens authenticate only the MCP endpoint; the approval and admin routes authenticate
  with the application's own session or guard, so an MCP token can never approve or manage.

### 2.4 OAuth 2.1 authorization server (O)

- **O1** Protected Resource Metadata (RFC 9728) at `/.well-known/oauth-protected-resource{path}`
  with `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported`.
- **O2** Authorization Server Metadata (RFC 8414) at `/.well-known/oauth-authorization-server{path}`
  with endpoints, `code_challenge_methods_supported: ["S256"]`,
  `token_endpoint_auth_methods_supported: ["none"]`,
  `authorization_response_iss_parameter_supported: true`,
  `client_id_metadata_document_supported: true`.
- **O3** Dynamic Client Registration (RFC 7591): `redirect_uris` (at most 5): HTTPS anywhere, HTTP
  only on loopback, private-use schemes only with a dot (reverse domain), no fragments. Throttled.
- **O4** Client ID Metadata Documents: an HTTPS `client_id` URL is fetched with the SSRF-safe
  fetcher (size cap, no redirects, public addresses only), its `client_id` must equal the URL, its
  redirect URIs pass O3, and it is cached.
- **O5** `GET /oauth/authorize` validates the request and shows a consent page to the logged-in
  application user (or redirects to the application's login URL); `POST` records the decision.
  The user may narrow the scope and expiry. Denial redirects with `access_denied`.
- **O6** PKCE S256 is required; `plain` is refused.
- **O7** `POST /oauth/token`: `authorization_code` (single use, 60-second life, bound to client,
  redirect URI, verifier and resource; replay revokes the tokens it minted) and `refresh_token`
  (rotation; reuse of a rotated refresh token revokes the family).
- **O8** The `resource` parameter is validated and bound to the token; a token presented to
  another MCP endpoint gets 401.
- **O9** Redirects carry `iss` (RFC 9207) and `state`.
- **O10** `POST /oauth/revoke` (RFC 7009).
- **O11** The user is re-checked (active, permissions) when a code or refresh token is exchanged
  (avoids W15).
- **O12** OAuth-issued tokens are listed as "connected apps" and revoked like any token.

### 2.5 Dangerous-action approval (D)

- **D1** A tool needs approval when it is marked `dangerous`, or when the server's approval policy
  matches it: categories `destructive` (annotation), `money`, `bulk`, `messaging`, `access` (tools
  declare categories), or a custom predicate. A tool may opt out with `approval = never`.
- **D2** Per-server mode: `approval` (default), `confirm_flag` (the PHP pattern: the tool gets a
  `confirm` boolean and refuses without it) or `off`.
- **D3** A call that needs approval doesn't run. It stores a pending approval: id, user, token,
  tenant, tool, the arguments encrypted with the app key, the SHA-256 of the canonical arguments,
  the redacted arguments for display, a summary, an expiry and an HMAC over all of these.
- **D4** The user is told in the app: a row in the package's database notification table, a
  broadcast on the private channel `mcp.approvals.{user_id}`, and an application hook (for mail or
  framework notifications through the package's notification channel).
- **D5** What the client gets depends on what it declared: the tasks extension gets a task
  (`working`, "waiting for approval in the app"); a modern client with URL elicitation gets
  `input_required` with a URL elicitation pointing to the approval page; any other client gets a
  normal result with `status: "pending_approval"`, the approval id, the approval URL and the name of
  the poll tool `get_approval_status`.
- **D6** HTTP endpoints for the app UI: list my approvals (filter by status), show one, approve,
  reject (with a reason). Only the user the token belongs to may decide (or a user with the
  approvals permission, if configured).
- **D7** On approval the action runs on the server exactly once: an atomic claim
  (`UPDATE ... WHERE status = 'approved' AND claimed_at IS NULL`), the HMAC and argument hash are
  verified, the token must still be valid and the user must still hold the permissions, and the
  call runs in the original tenant. The result is stored for the task, the poll tool and the UI.
- **D8** Approvals expire (default 15 minutes); approving an expired one gets 410; a rejected or
  expired approval never runs.
- **D9** A rejection completes the task with an error result, answers the poll tool with
  `rejected`, and is audited.
- **D10** Every step is audited: `pending_approval` when requested, then `ok`, `error`,
  `rejected` or `expired`.

### 2.6 Files (F)

- **F1** `FileInput` arguments accept base64 (`data:` URIs too), an HTTPS URL, or the id of a
  presigned upload. Size is checked before decoding (from the base64 length) and after.
- **F2** The content's MIME type is sniffed from its bytes and must be on the tool's allow-list;
  SVG and HTML are refused unless allowed explicitly; the declared type must agree with the bytes.
- **F3** Presigned uploads: the `request_upload` tool returns a short-lived, signed `PUT` URL served
  by the package (so it works on every storage driver), with the size and type limits recorded; the
  upload route enforces them, a URL takes one upload, and the upload is verified again (size,
  sniffed type, scan) when a tool first uses it. It is bound to the user and the tenant, used once,
  and expires.
- **F4** URL inputs go through an SSRF-safe fetcher: `http`/`https` only, ports 80 and 443, every
  resolved address must be public (private, loopback, link-local, CGNAT, multicast, mapped and
  NAT64 ranges refused), the connection is pinned to the checked address, no redirects, connect and
  total timeouts, and the body is streamed with a hard size cap (avoids W10).
- **F5** A virus-scan hook runs on every upload before a tool sees it; an infected or failed scan
  refuses the file and is audited (avoids W11).
- **F6** Downloads: `FileOutput` stores or points at a file and returns a `resource_link` with a
  signed URL that lives 5 minutes by default, works only in the issuing tenant, and streams the file
  (avoids W9). Small text and images may be inlined below a threshold; larger content is never
  inlined.
- **F7** File names and paths are normalized; `..`, absolute paths, backslashes, NUL and control
  characters are refused.
- **F8** With tenancy, files live under the tenant's prefix and a signed link is valid only in its
  tenant.

### 2.7 Audit and limits (L)

- **L1** Every `tools/call`, `resources/read` and `prompts/get` is recorded, refusals included:
  user, token, tool, redacted arguments, redacted result, status (`ok`, `error`, `denied`,
  `rate_limited`, `pending_approval`, `rejected`, `expired`), duration, client, IP, connection,
  tenant.
- **L2** Redaction by key (password, secret, token, api_key, private_key, credential,
  authorization, auth_code, code_verifier, client_secret, otp, cvv, card_number, iban,
  account_number, signature, access_key, pairing, webhook_url, bearer; configurable), strings
  clipped at 500 characters, lists at 10 items, depth 6, base64 blobs dropped.
- **L3** Errors never leak: the client and the audit log get a safe message and a reference id; the
  full error goes only to the application log (avoids W7).
- **L4** Result size cap without breaking JSON: an oversized result becomes a tool error asking the
  model to narrow the call, applied to every result shape (avoids W6).
- **L5** Per-token rate limit counted per tool call (meta tools count their inner call), with
  per-tool budgets, and a per-IP limit for requests without a token (avoids W8).
- **L6** Connections are recorded (client name, version, protocol version, token, user, IP, call
  count, last tool, last seen).
- **L7** `mcp:prune` deletes audit rows older than the retention, plus expired codes, uploads,
  approvals and stale OAuth clients; it has a dry run and refuses 0 days. The provider schedules it
  daily (avoids W14).
- **L8** With the `tenancy` feature every row carries the tenant id, every query is scoped to the
  current tenant, routes resolve the tenant from the host or a header, and a token minted in one
  tenant doesn't work in another. Central and tenant servers can be mounted side by side.

### 2.8 Admin API (M)

- **M1** `GET /mcp/tokens`: the caller's tokens (`?scope=all`: everyone's, with the manage
  permission), each with its source (`manual` or `oauth`, so connected apps are listed too).
- **M2** `POST /mcp/tokens` (the only response that contains the token, plus the MCP URLs) and
  `DELETE /mcp/tokens/{id}` (T1, T2, T7).
- **M3** `GET /mcp/admin/connections` with active, token and client filters and pagination.
- **M4** `GET /mcp/admin/activity` (status, tool, token, user, problems-only, from/to filters, all
  validated, 422 on bad input; LIKE input escaped), `GET /mcp/admin/activity/{id}` with payloads,
  `GET /mcp/admin/summary?days=N` (totals, statuses, top tools and users, calls per day) (avoids
  W13).
- **M5** `GET /mcp/catalogue`: groups with read and write tools, their permissions and which
  ones the caller holds (and so may grant), the token lifetime limits and the servers.

### 2.9 Packaging (K)

- **K1** Features: `postgres` (default), `mysql`, `sqlite`, `permission`, `tenancy`.
- **K2** Migrations for every table ship with the crate and run with the application's migrations.
- **K3** Configuration through a `McpConfig` section with environment variables.
- **K4** An example application in `examples/` shows an existing app adding MCP in a few lines.
- **K5** README, CHANGELOG, MIT license, CI workflow (fmt, clippy, tests on SQLite and PostgreSQL).

## 3. Not in scope, and why

| Item | Reason |
| --- | --- |
| stdio transport | The crate serves web applications through their router. A stdio server has no request, session or tenant to authorize against. |
| Sampling, roots, logging (`notifications/message`) | Deprecated in 2026-07-28. `_meta` log levels are accepted and ignored. |
| Server-initiated requests on a legacy `GET` stream, and SSE resumption | The spec lets servers answer `GET` with 405; resumption was removed in 2026-07-28. Approvals work without them (D5). |
| OpenID Connect discovery | Optional in the spec; MCP clients use RFC 8414 metadata. |
| `resources/subscribe` for legacy sessions | Needs a server-to-client stream; modern clients use `subscriptions/listen` (P18). |
