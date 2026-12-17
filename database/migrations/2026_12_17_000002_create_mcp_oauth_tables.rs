use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("mcp_oauth_clients", |table| {
            table.id();
            table.string("tenant_id").default("").index();
            table.string("client_id").length(512);
            table.string("client_name");
            table.text("redirect_uris");
            table.string("kind").length(16);
            table.big_integer("fetched_at").nullable();
            table.big_integer("last_used_at").nullable();
            table.big_integer("created_at");
            // A metadata-document client is cached once per tenant.
            table.unique(["tenant_id", "client_id"]);
        })
        .await?;
    tx.schema()
        .create("mcp_oauth_codes", |table| {
            table.id();
            table.string("tenant_id").default("").index();
            table.string("code_hash").length(64).unique();
            table.string("client_id").length(512);
            table.text("redirect_uri");
            table.string("code_challenge");
            table.text("resource");
            table.text("scope");
            table.string("user_id");
            table.string("user_type");
            table.integer("token_days").nullable();
            table.big_integer("token_id").nullable();
            table.big_integer("expires_at").index();
            table.big_integer("used_at").nullable();
            table.big_integer("created_at");
        })
        .await
}
