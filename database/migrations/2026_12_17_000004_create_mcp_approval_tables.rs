use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("mcp_approvals", |table| {
            table.string("id").length(36).primary();
            table.string("tenant_id").default("").index();
            table.string("server").length(64);
            table.string("tool");
            table.string("user_id").index();
            table.string("user_type");
            table.big_integer("token_id");
            table.text("arguments_encrypted");
            table.string("arguments_hash").length(64);
            table.text("arguments_redacted");
            table.text("summary");
            table.text("categories");
            table.string("status").length(20).index();
            table.string("client_mode").length(16);
            table.text("reason").nullable();
            table.string("signature");
            table.string("decided_by").nullable();
            table.big_integer("decided_at").nullable();
            table.big_integer("claimed_at").nullable();
            table.big_integer("executed_at").nullable();
            table.text("result_encrypted").nullable();
            table.text("result_redacted").nullable();
            table.boolean("result_is_error").nullable();
            table.big_integer("expires_at");
            table.big_integer("created_at");
            table.big_integer("updated_at");
        })
        .await?;
    tx.schema()
        .create("mcp_notifications", |table| {
            table.string("id").length(36).primary();
            table.string("tenant_id").default("").index();
            table.string("notifiable_type");
            table.string("notifiable_id");
            table.string("type");
            table.text("data");
            table.big_integer("read_at").nullable();
            table.big_integer("created_at");
            table.index(["notifiable_type", "notifiable_id"]);
        })
        .await?;
    tx.schema()
        .create("mcp_uploads", |table| {
            table.string("id").length(36).primary();
            table.string("tenant_id").default("").index();
            table.string("user_id");
            table.big_integer("token_id");
            table.text("path");
            table.string("filename");
            table.big_integer("max_bytes");
            table.text("mime_types");
            table.string("status").length(16);
            table.big_integer("size").nullable();
            table.string("mime_type").nullable();
            table.big_integer("expires_at");
            table.big_integer("created_at");
        })
        .await?;
    tx.schema()
        .create("mcp_used_states", |table| {
            table.string("nonce").length(64).primary();
            table.big_integer("expires_at").index();
        })
        .await
}
