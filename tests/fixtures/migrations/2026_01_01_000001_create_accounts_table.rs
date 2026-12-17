pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("accounts", |table| {
            table.id();
            table.string("email").unique();
            table.string("name");
            table.string("password");
            table.remember_token();
            table.boolean("active").default(true);
        })
        .await?;
    tx.schema()
        .create("grants", |table| {
            table.id();
            table.string("user_id");
            table.string("permission");
        })
        .await?;
    tx.schema()
        .create("tool_runs", |table| {
            table.id();
            table.string("tool");
            table.string("detail").default("");
        })
        .await
}
