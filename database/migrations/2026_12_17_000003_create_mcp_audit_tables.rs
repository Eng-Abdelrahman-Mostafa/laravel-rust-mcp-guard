use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("mcp_connections", |table| {
            table.id();
            table.string("tenant_id").default("").index();
            table.string("connection_key").length(64).unique();
            table.string("session_id").length(64).nullable().unique();
            table.string("server").length(64);
            table.string("protocol_version").length(20);
            table.string("client_name").nullable().index();
            table.string("client_version").nullable();
            table.big_integer("token_id").nullable().index();
            table.string("token_name").nullable();
            table.string("user_id").nullable();
            table.string("user_type").nullable();
            table.string("user_name").nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.big_integer("calls_count").default(0);
            table.string("last_tool").nullable();
            table.big_integer("ended_at").nullable();
            table.big_integer("last_seen_at").index();
            table.big_integer("created_at");
        })
        .await?;
    tx.schema()
        .create("mcp_tool_calls", |table| {
            table.id();
            table.string("tenant_id").default("").index();
            table.string("server").length(64);
            table.string("kind").length(16);
            table.string("tool").index();
            table.string("status").length(20).index();
            table.text("arguments").nullable();
            table.text("result").nullable();
            table.text("error_message").nullable();
            table.string("error_reference").nullable();
            table.big_integer("duration_ms").default(0);
            table.big_integer("token_id").nullable().index();
            table.string("token_name").nullable();
            table.string("user_id").nullable().index();
            table.string("user_type").nullable();
            table.string("user_name").nullable();
            table.string("user_email").nullable();
            table.string("client_name").nullable();
            table.string("client_version").nullable();
            table.big_integer("connection_id").nullable();
            table.string("ip_address").length(45).nullable();
            table.string("approval_id").length(36).nullable();
            table.big_integer("created_at").index();
        })
        .await
}
