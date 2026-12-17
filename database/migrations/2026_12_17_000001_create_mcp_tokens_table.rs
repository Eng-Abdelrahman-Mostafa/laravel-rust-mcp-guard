use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("mcp_tokens", |table| {
            table.id();
            table.string("tenant_id").default("").index();
            table.string("user_id").index();
            table.string("user_type");
            table.string("name");
            table.string("prefix").length(16);
            table.string("token_hash").length(64).unique();
            table.text("scope");
            table.string("source").length(16);
            table.string("client_id").nullable();
            table.text("resource").nullable();
            table.string("refresh_hash").length(64).nullable().unique();
            table.string("previous_refresh_hash").length(64).nullable().index();
            table.big_integer("refresh_expires_at").nullable();
            table.big_integer("expires_at").nullable();
            table.big_integer("last_used_at").nullable();
            table.big_integer("revoked_at").nullable();
            table.big_integer("created_at");
        })
        .await
}
